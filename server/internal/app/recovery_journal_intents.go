package app

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed recovery_journal_intents.sql
var recoveryJournalIntentsSQL string

type recoveryJournalIntentStore struct {
	pool           *pgxpool.Pool
	instance       string
	keyID          string
	decryptionKeys map[string][]byte
	client         *recoveryJournalClient
	sender         bool
}

func initializeRecoveryJournalIntents(ctx context.Context, pool *pgxpool.Pool, instance string) error {
	if !recoveryJournalHex(instance, 32) {
		return errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := beginDatabaseTx(ctx, pool)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,pg_temp; SET LOCAL timezone='UTC'`); err != nil {
		return err
	}
	if err = recoveryJournalApplicationOwner(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('milvago/recovery/intents-index',0))`); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, instance); err != nil {
		return err
	}
	var same bool
	if err = tx.QueryRow(ctx, `SELECT instance=$1 FROM public.recovery_journal_checkpoint WHERE singleton`, instance).Scan(&same); err != nil || !same {
		return errRecoveryJournalEvidence
	}
	var existed bool
	if err = tx.QueryRow(ctx, `SELECT to_regclass('public.recovery_journal_intents') IS NOT NULL`).Scan(&existed); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, recoveryJournalIntentsSQL); err != nil {
		return err
	}
	if !existed {
		if _, err = tx.Exec(ctx, `CREATE INDEX recovery_journal_intents_pending ON public.recovery_journal_intents(instance,created_at,event_id) WHERE record IS NULL`); err != nil {
			return err
		}
	}
	if err = validateRecoveryJournalIntents(ctx, tx); err != nil {
		return err
	}
	if err = validateRecoveryJournalIntentChecks(ctx, tx); err != nil {
		return err
	}
	if err = initializeRecoveryJournalProfileRejections(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func validateRecoveryJournalIntentChecks(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE milvago_recovery_intent_contract (LIKE public.recovery_journal_intents) ON COMMIT DROP`); err != nil {
		return err
	}
	for _, check := range []string{
		`instance ~ '^[0-9a-f]{32}$'`, `event_id ~ '^[0-9a-f]{32}$'`, `octet_length(envelope) BETWEEN 2 AND 65536`,
		`octet_length(record) BETWEEN 2 AND 65536`, `octet_length(record_hash)=32`, `sequence>0`, `isfinite(created_at)`,
		`(record IS NULL AND record_hash IS NULL AND sequence IS NULL) OR(record IS NOT NULL AND record_hash IS NOT NULL AND sequence IS NOT NULL)`,
		`((convert_from(envelope,'UTF8')::jsonb)->>'instance') IS NOT DISTINCT FROM instance`,
		`((convert_from(envelope,'UTF8')::jsonb)->>'event') IS NOT DISTINCT FROM event_id`,
		`record IS NULL OR record_hash=sha256(convert_to('milvago/recovery/hash/v1','UTF8')||decode('00','hex')||record)`,
		`record IS NULL OR ((convert_from(record,'UTF8')::jsonb)->'envelope') IS NOT DISTINCT FROM convert_from(envelope,'UTF8')::jsonb`,
		`record IS NULL OR (((convert_from(record,'UTF8')::jsonb)->>'sequence')::bigint) IS NOT DISTINCT FROM sequence`,
	} {
		if _, err := tx.Exec(ctx, `ALTER TABLE pg_temp.milvago_recovery_intent_contract ADD CHECK (`+check+`)`); err != nil {
			return err
		}
	}
	var valid bool
	if err := tx.QueryRow(ctx, `WITH expected AS(SELECT pg_get_expr(conbin,conrelid) expr FROM pg_constraint
 WHERE conrelid='pg_temp.milvago_recovery_intent_contract'::regclass AND contype='c'), actual AS(
 SELECT pg_get_expr(conbin,conrelid) expr FROM pg_constraint WHERE conrelid='public.recovery_journal_intents'::regclass AND contype='c' AND convalidated)
 SELECT NOT EXISTS(SELECT expr FROM expected EXCEPT SELECT expr FROM actual)
 AND NOT EXISTS(SELECT expr FROM actual EXCEPT SELECT expr FROM expected)`).Scan(&valid); err != nil || !valid {
		return errors.New("recovery journal intents have incompatible constraints")
	}
	_, err := tx.Exec(ctx, `DROP TABLE pg_temp.milvago_recovery_intent_contract`)
	return err
}

func validateRecoveryJournalIntents(ctx context.Context, tx pgx.Tx) error {
	if err := validateRecoveryJournalIntentsCore(ctx, tx); err != nil {
		return err
	}
	return validateRecoveryJournalPendingIndex(ctx, tx)
}

func validateRecoveryJournalPendingIndex(ctx context.Context, tx pgx.Tx) error {
	var valid bool
	err := tx.QueryRow(ctx, `SELECT c.relowner=t.relowner AND c.relkind='i' AND c.relpersistence='p' AND am.amname='btree'
 AND i.indrelid=t.oid AND i.indisvalid AND i.indisready AND i.indislive AND NOT i.indisunique AND NOT i.indisexclusion AND NOT i.indisprimary
 AND i.indnkeyatts=3 AND i.indnatts=3 AND i.indexprs IS NULL AND pg_get_expr(i.indpred,i.indrelid)='(record IS NULL)'
 AND NOT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid)
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY k(attnum,n)
 JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=k.attnum ORDER BY k.n)=ARRAY['instance','created_at','event_id']
 AND (SELECT bool_and(i.indcollation[(k.n-1)::integer]=a.attcollation AND i.indoption[(k.n-1)::integer]=0
 AND op.opcintype=a.atttypid AND op.opcdefault AND op.opcmethod=c.relam)
 FROM unnest(i.indkey) WITH ORDINALITY k(attnum,n) JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=k.attnum
 JOIN pg_opclass op ON op.oid=i.indclass[(k.n-1)::integer])
 FROM pg_class c JOIN pg_index i ON i.indexrelid=c.oid JOIN pg_am am ON am.oid=c.relam
 JOIN pg_class t ON t.oid=to_regclass('public.recovery_journal_intents') WHERE c.oid=to_regclass('public.recovery_journal_intents_pending')`).Scan(&valid)
	if err != nil || !valid {
		return errors.New("recovery journal pending index is incompatible")
	}
	return nil
}

func validateRecoveryJournalIntentsCore(ctx context.Context, tx pgx.Tx) error {
	var valid bool
	err := tx.QueryRow(ctx, `SELECT c.relowner=(SELECT relowner FROM pg_class WHERE oid=to_regclass('public.recovery_journal_checkpoint'))
 AND (c.relowner=current_user::regrole OR current_user=$2) AND c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner
 AND NOT(a.grantee=(SELECT oid FROM pg_roles WHERE rolname=$2) AND a.privilege_type='SELECT' AND NOT a.is_grantable))
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner
 AND NOT(a.grantee=(SELECT oid FROM pg_roles WHERE rolname=$2) AND x.attname IN('record','record_hash','sequence') AND a.privilege_type='UPDATE' AND NOT a.is_grantable))
 AND (SELECT count(*)=1 FROM pg_policy WHERE polrelid=c.oid)
 AND EXISTS(SELECT 1 FROM pg_policy p WHERE p.polrelid=c.oid AND p.polname='instance_scope' AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
 AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)
 AND regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g')=$1)
 AND (SELECT count(*)=13 AND bool_and(convalidated) FROM pg_constraint WHERE conrelid=c.oid AND contype='c')
 AND (SELECT count(*)=2 AND bool_and(k.convalidated AND NOT k.condeferrable AND i.indisvalid AND i.indisready AND i.indisunique
 AND i.indnkeyatts=2 AND i.indnatts=2 AND i.indpred IS NULL AND i.indexprs IS NULL
 AND CASE k.contype WHEN 'p' THEN k.conkey=ARRAY[1::smallint,2::smallint] AND i.indisprimary
 ELSE k.conkey=ARRAY[1::smallint,6::smallint] AND NOT i.indisprimary AND NOT i.indnullsnotdistinct END)
 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype IN('p','u'))
 AND (SELECT count(*)=2 AND bool_and(t.tgenabled='O' AND NOT t.tgisinternal AND t.tgnargs=0 AND t.tgqual IS NULL AND cardinality(t.tgattr)=0
 AND NOT t.tgdeferrable AND t.tgfoid=to_regprocedure('public.require_recovery_journal_intent_immutability()')
 AND ((t.tgname='recovery_journal_intent_no_rewrite' AND t.tgtype=27) OR(t.tgname='recovery_journal_intent_no_truncate' AND t.tgtype=34)))
 FROM pg_trigger t WHERE t.tgrelid=c.oid)
 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('public.require_recovery_journal_intent_immutability()')
 AND p.proowner=c.relowner AND NOT p.prosecdef AND NOT p.proisstrict AND p.provolatile='v' AND p.proparallel='u'
 AND p.pronargs=0 AND p.prorettype='trigger'::regtype AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f' AND (conrelid=c.oid OR confrelid=c.oid))
 AND (SELECT array_agg(attname::text ORDER BY attnum)=ARRAY['instance','event_id','envelope','record','record_hash','sequence','created_at','organization_id']
 AND array_agg(format_type(atttypid,atttypmod) ORDER BY attnum)=ARRAY['text','text','bytea','bytea','bytea','bigint','timestamp with time zone','uuid']
 AND bool_and(attgenerated='' AND attidentity='' AND attnotnull=(attname IN('instance','event_id','envelope','created_at','organization_id')))
 FROM pg_attribute WHERE attrelid=c.oid AND attnum>0 AND NOT attisdropped)
 FROM pg_class c WHERE c.oid=to_regclass('public.recovery_journal_intents')`,
		`instance=NULLIFcurrent_setting'milvago.recovery_instance'::text,true,''::text`, recoveryJournalSenderRole).Scan(&valid)
	if err != nil || !valid {
		return errors.New("recovery journal intent storage has incompatible authority")
	}
	return nil
}

func (store *recoveryJournalIntentStore) begin(ctx context.Context) (pgx.Tx, error) {
	if store.pool == nil || !recoveryJournalHex(store.instance, 32) {
		return nil, errRecoveryJournalEvidence
	}
	if !store.sender {
		if !recoveryJournalHex(store.keyID, 32) || len(store.decryptionKeys) < 1 || len(store.decryptionKeys) > recoveryJournalKeyLimit || len(store.decryptionKeys[store.keyID]) != 32 {
			return nil, errRecoveryJournalEvidence
		}
		for id, key := range store.decryptionKeys {
			if !recoveryJournalHex(id, 32) || len(key) != 32 {
				return nil, errRecoveryJournalEvidence
			}
		}
	}
	tx, err := beginDatabaseTxOptions(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	fail := func(err error) (pgx.Tx, error) { rollbackReadmodelWork(tx); return nil, err }
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return fail(err)
	}
	if _, err = tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,pg_temp; SET LOCAL timezone='UTC'`); err != nil {
		return fail(err)
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, store.instance); err != nil {
		return fail(err)
	}
	lock := `LOCK TABLE public.recovery_journal_intents IN ROW EXCLUSIVE MODE NOWAIT`
	if store.sender {
		lock = `LOCK TABLE public.recovery_journal_intents IN ACCESS SHARE MODE NOWAIT`
	}
	if _, err = tx.Exec(ctx, lock); err != nil {
		return fail(err)
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.recovery_journal_profile_rejections IN ACCESS SHARE MODE NOWAIT`); err != nil {
		return fail(err)
	}
	var same bool
	if store.sender {
		if err = validateRecoveryJournalSenderPrincipal(ctx, tx); err != nil {
			return fail(err)
		}
		if err = tx.QueryRow(ctx, `SELECT public.recovery_journal_instance_matches($1)`, store.instance).Scan(&same); err != nil || !same {
			return fail(errRecoveryJournalEvidence)
		}
	} else {
		if err = recoveryJournalApplicationOwner(ctx, tx); err != nil {
			return fail(err)
		}
		if err = tx.QueryRow(ctx, `SELECT instance=$1 FROM public.recovery_journal_checkpoint WHERE singleton`, store.instance).Scan(&same); err != nil || !same {
			return fail(errRecoveryJournalEvidence)
		}
	}
	if err = validateRecoveryJournalIntents(ctx, tx); err != nil {
		return fail(err)
	}
	if err = validateRecoveryJournalProfileRejections(ctx, tx); err != nil {
		return fail(err)
	}
	return tx, nil
}

func (store *recoveryJournalIntentStore) stage(ctx context.Context, eventID, kind string, fact recoveryJournalFact) (recoveryJournalEnvelope, error) {
	if store.sender || !recoveryJournalHex(eventID, 32) || !fact.valid(kind) {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := store.begin(ctx)
	if err != nil {
		return recoveryJournalEnvelope{}, err
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('milvago/recovery/intent/'||$1||'/'||$2,0))`, store.instance, eventID); err != nil {
		return recoveryJournalEnvelope{}, err
	}
	var wire []byte
	var organization string
	err = tx.QueryRow(ctx, `SELECT envelope,organization_id::text FROM public.recovery_journal_intents WHERE instance=$1 AND event_id=$2 FOR UPDATE`, store.instance, eventID).Scan(&wire, &organization)
	if err == nil {
		if organization != fact.Organization {
			return recoveryJournalEnvelope{}, errRecoveryJournalConflict
		}
		var event recoveryJournalEnvelope
		if decodeRecoveryJournalJSON(wire, &event) != nil || !event.valid() || event.Instance != store.instance || event.EventID != eventID {
			return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
		}
		original, err := openRecoveryJournalFact(store.decryptionKeys[event.KeyID], event)
		if err != nil {
			return recoveryJournalEnvelope{}, err
		}
		if event.Kind != kind || original != fact {
			return recoveryJournalEnvelope{}, errRecoveryJournalConflict
		}
		if err = tx.Commit(ctx); err != nil {
			return recoveryJournalEnvelope{}, err
		}
		return event, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return recoveryJournalEnvelope{}, err
	}
	event, err := sealRecoveryJournalFact(store.decryptionKeys[store.keyID], recoveryJournalEnvelope{Version: recoveryJournalVersion, Instance: store.instance,
		EventID: eventID, KeyID: store.keyID, Kind: kind}, fact)
	if err != nil {
		return recoveryJournalEnvelope{}, err
	}
	wire, err = json.Marshal(event)
	if err != nil || len(wire) > recoveryJournalWireLimit {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	var persisted []byte
	if err = tx.QueryRow(ctx, `INSERT INTO public.recovery_journal_intents(instance,event_id,envelope,created_at,organization_id)
 VALUES($1,$2,$3,clock_timestamp(),$4) RETURNING envelope`, store.instance, eventID, wire, fact.Organization).Scan(&persisted); err != nil {
		return recoveryJournalEnvelope{}, err
	}
	if !bytes.Equal(wire, persisted) {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	if err = tx.Commit(ctx); err != nil {
		return recoveryJournalEnvelope{}, err
	}
	return event, nil
}

type recoveryJournalIntentDelivery struct {
	// A nonzero Record is authenticated external acceptance even if saving its
	// local receipt failed. A transport error alone proves no acknowledgement.
	Record recoveryJournalRecord
	Saved  bool
	// Rejected names a proven unaccepted proposal, never a successful application mutation.
	// It is never an acknowledgement of any accepted application decision.
	Rejected bool
}

func (store *recoveryJournalIntentStore) send(ctx context.Context, eventID string) (delivery recoveryJournalIntentDelivery, resultErr error) {
	if store.client == nil || store.client.instance != store.instance || !recoveryJournalHex(eventID, 32) {
		return delivery, errRecoveryJournalEvidence
	}
	read, cancel := context.WithTimeout(ctx, 6*time.Second)
	tx, err := store.begin(read)
	if err != nil {
		cancel()
		return delivery, err
	}
	var wire []byte
	var rejected bool
	err = tx.QueryRow(read, `SELECT CASE WHEN octet_length(i.envelope) BETWEEN 2 AND 65536 THEN i.envelope END,
 EXISTS(SELECT 1 FROM public.recovery_journal_profile_rejections r WHERE r.instance=i.instance AND r.event_id=i.event_id)
 FROM public.recovery_journal_intents i WHERE i.instance=$1 AND i.event_id=$2`, store.instance, eventID).Scan(&wire, &rejected)
	rollbackReadmodelWork(tx)
	cancel()
	if err != nil {
		return delivery, err
	}
	var event recoveryJournalEnvelope
	if decodeRecoveryJournalJSON(wire, &event) != nil || !event.valid() || event.Instance != store.instance || event.EventID != eventID {
		return delivery, errRecoveryJournalEvidence
	}
	if !store.sender {
		if _, err := openRecoveryJournalFact(store.decryptionKeys[event.KeyID], event); err != nil {
			return delivery, err
		}
	}
	if rejected {
		if err := store.confirmSavedRejection(ctx, event); err != nil {
			return delivery, err
		}
		delivery.Rejected = true
		return delivery, nil
	}
	// There is intentionally no open database transaction during network I/O.
	record, err := store.client.append(ctx, event)
	if err != nil {
		if event.Kind == "membership_profile" && (errors.Is(err, errRecoveryJournalHeadChanged) || errors.Is(err, errRecoveryJournalConflict)) {
			return store.resolveProfileProposal(ctx, event)
		}
		return delivery, err
	}
	delivery.Record = record
	if err := store.saveReceipt(ctx, event, record); err != nil {
		return delivery, err
	}
	delivery.Saved = true
	return delivery, nil
}

func (store *recoveryJournalIntentStore) saveReceipt(ctx context.Context, event recoveryJournalEnvelope, record recoveryJournalRecord) error {
	if store.client == nil || !event.valid() || event.Instance != store.instance {
		return errRecoveryJournalEvidence
	}
	digest, err := verifyRecoveryJournalRecord(store.client.publicKeys[record.SigningKey], record.SigningKey, store.instance, record.Sequence, record.Previous, record)
	if err != nil {
		return err
	}
	wanted, err := json.Marshal(event)
	if err != nil {
		return errRecoveryJournalEvidence
	}
	actual, err := json.Marshal(record.Envelope)
	if err != nil || !bytes.Equal(wanted, actual) {
		return errRecoveryJournalEvidence
	}
	receipt, err := json.Marshal(record)
	if err != nil || len(receipt) > recoveryJournalWireLimit {
		return errRecoveryJournalEvidence
	}
	hash, err := hex.DecodeString(digest)
	if err != nil {
		return errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := store.begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	var original, existing []byte
	var received bool
	if err = tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(envelope) BETWEEN 2 AND 65536 THEN envelope END,
 CASE WHEN octet_length(record) BETWEEN 2 AND 65536 THEN record END,record IS NOT NULL
 FROM public.recovery_journal_intents WHERE instance=$1 AND event_id=$2 FOR UPDATE`,
		store.instance, event.EventID).Scan(&original, &existing, &received); err != nil {
		return err
	}
	if !bytes.Equal(original, wanted) {
		return errRecoveryJournalConflict
	}
	if received {
		if !bytes.Equal(existing, receipt) {
			return errRecoveryJournalEvidence
		}
		if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	var rejected bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.recovery_journal_profile_rejections WHERE instance=$1 AND event_id=$2)`, store.instance, event.EventID).Scan(&rejected); err != nil || rejected {
		return errRecoveryJournalEvidence
	}
	var persisted []byte
	if err = tx.QueryRow(ctx, `UPDATE public.recovery_journal_intents SET record=$3,record_hash=$4,sequence=$5
 WHERE instance=$1 AND event_id=$2 AND record IS NULL RETURNING record`, store.instance, event.EventID, receipt, hash, record.Sequence).Scan(&persisted); err != nil {
		return err
	}
	if !bytes.Equal(persisted, receipt) {
		return errRecoveryJournalEvidence
	}
	return tx.Commit(ctx)
}
