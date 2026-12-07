package app

import (
	"context"
	_ "embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed recovery_journal_genesis_storage.sql
var recoveryJournalHumanGenesisSQL string

func validateRecoveryJournalHumanGenesisCatalog(ctx context.Context, tx pgx.Tx, runtimeRole string) error {
	body, err := membershipRecoveryFunctionBody(recoveryJournalHumanGenesisSQL, "$genesis$")
	if err != nil {
		return err
	}
	var valid bool
	err = tx.QueryRow(ctx, `SELECT c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.recovery_journal_identity'::regclass)
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner
 AND NOT(a.grantee=$1::regrole AND a.privilege_type='SELECT' AND NOT a.is_grantable))
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND (SELECT array_agg(attname::text ORDER BY attnum)=ARRAY['instance','sequence','record','record_hash']
 AND array_agg(format_type(atttypid,atttypmod) ORDER BY attnum)=ARRAY['text','bigint','bytea','bytea']
 AND bool_and(attnotnull AND attgenerated='' AND attidentity='' AND NOT atthasdef)
 FROM pg_attribute WHERE attrelid=c.oid AND attnum>0 AND NOT attisdropped)
 AND (SELECT count(*)=1 AND bool_and(p.polname='instance_scope' AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
 AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)
 AND regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g')=$2) FROM pg_policy p WHERE p.polrelid=c.oid)
 AND (SELECT count(*)=8 AND bool_and(convalidated AND conenforced) FROM pg_constraint WHERE conrelid=c.oid AND contype='c')
 AND (SELECT count(*)=1 AND bool_and(k.convalidated AND NOT k.condeferrable AND k.conkey=ARRAY[1::smallint]
 AND i.indisvalid AND i.indisready AND i.indisunique AND i.indisprimary AND i.indnkeyatts=1 AND i.indnatts=1
 AND i.indexprs IS NULL AND i.indpred IS NULL) FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype='p')
 AND NOT EXISTS(SELECT 1 FROM pg_constraint WHERE (conrelid=c.oid AND contype IN('f','u','x')) OR (confrelid=c.oid AND contype='f'))
 AND NOT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class=c.oid)
 AND (SELECT count(*)=2 AND bool_and(t.tgenabled='A' AND t.tgnargs=0 AND t.tgqual IS NULL AND cardinality(t.tgattr)=0 AND NOT t.tgdeferrable
 AND t.tgfoid=to_regprocedure('public.refuse_recovery_journal_rewrite()')
 AND ((t.tgname='recovery_journal_genesis_no_rewrite' AND t.tgtype=27) OR(t.tgname='recovery_journal_genesis_no_truncate' AND t.tgtype=34)))
 FROM pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal)
 AND (SELECT count(*)=1 AND bool_and(t.tgenabled='A' AND t.tgtype=5 AND t.tgnargs=0 AND t.tgqual IS NULL AND cardinality(t.tgattr)=0 AND NOT t.tgdeferrable
 AND t.tgfoid=to_regprocedure('public.capture_recovery_journal_human_genesis()')) FROM pg_trigger t
 WHERE t.tgrelid='public.recovery_journal_records'::regclass AND t.tgname='recovery_journal_genesis_capture' AND NOT t.tgisinternal)
 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('public.capture_recovery_journal_human_genesis()')
 AND p.proowner=c.relowner AND p.prosecdef AND NOT p.proisstrict AND NOT p.proretset AND p.prorettype='trigger'::regtype
 AND p.provolatile='v' AND p.proparallel='u' AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND p.prosrc=$3
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))
 FROM pg_class c WHERE c.oid=to_regclass('public.recovery_journal_human_genesis')`, runtimeRole,
		`instance=NULLIFcurrent_setting'milvago.recovery_instance'::text,true,''::text`, body).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("recovery journal human genesis has incompatible storage authority")
	}
	return nil
}

func (store *recoveryJournalStore) humanGenesisInTx(ctx context.Context, tx pgx.Tx) (recoveryJournalRecord, bool, error) {
	var sequence uint64
	var wire, hash []byte
	err := tx.QueryRow(ctx, `SELECT sequence,record,record_hash FROM public.recovery_journal_human_genesis WHERE instance=$1`, store.instance).Scan(&sequence, &wire, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return recoveryJournalRecord{}, false, nil
	}
	if err != nil {
		return recoveryJournalRecord{}, false, err
	}
	record, _, err := store.checkedRecord(wire, hash, sequence)
	if err != nil || record.Envelope.Kind != "human_genesis" {
		return recoveryJournalRecord{}, false, errRecoveryJournalEvidence
	}
	return record, true, nil
}

func (store *recoveryJournalStore) humanGenesis(ctx context.Context, sequence uint64, hash string) (recoveryJournalRecord, error) {
	if sequence == 0 || !recoveryJournalCheckpoint(sequence, hash) {
		return recoveryJournalRecord{}, errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := store.begin(ctx)
	if err != nil {
		return recoveryJournalRecord{}, err
	}
	defer rollbackReadmodelWork(tx)
	record, found, err := store.humanGenesisInTx(ctx, tx)
	if err != nil || !found || record.Sequence != sequence {
		return recoveryJournalRecord{}, errRecoveryJournalEvidence
	}
	actual, err := verifyRecoveryJournalRecord(store.publicKeys[record.SigningKey], record.SigningKey, store.instance, sequence, record.Previous, record)
	if err != nil || actual != hash {
		return recoveryJournalRecord{}, errRecoveryJournalEvidence
	}
	if err := tx.Commit(ctx); err != nil {
		return recoveryJournalRecord{}, err
	}
	return record, nil
}

func (store *recoveryJournalStore) humanGenesisCursor(ctx context.Context, tx pgx.Tx) (recoveryJournalReplayCursor, error) {
	record, found, err := store.humanGenesisInTx(ctx, tx)
	if err != nil || !found {
		return recoveryJournalReplayCursor{}, err
	}
	hash, err := verifyRecoveryJournalRecord(store.publicKeys[record.SigningKey], record.SigningKey, store.instance, record.Sequence, record.Previous, record)
	if err != nil {
		return recoveryJournalReplayCursor{}, err
	}
	return recoveryJournalReplayCursor{Sequence: record.Sequence, Hash: hash}, nil
}

// A captured head locates immutable history, not current serving authority.
// The controller must challenge a new head before releasing traffic.
func (client *recoveryJournalClient) humanGenesis(ctx context.Context, head recoveryJournalHead) (recoveryJournalRecord, bool, error) {
	if err := verifyRecoveryJournalHead(client.publicKeys[client.signingKey], client.signingKey, client.instance, head.Challenge, 0, recoveryJournalRootHash, head, time.Unix(head.Issued, 0)); err != nil {
		return recoveryJournalRecord{}, false, err
	}
	if head.GenesisSequence == 0 {
		return recoveryJournalRecord{}, false, nil
	}
	var record recoveryJournalRecord
	if err := client.request(ctx, "/v1/human-genesis", recoveryJournalMembershipProfileRequest{Sequence: head.GenesisSequence, Hash: head.GenesisHash}, &record, recoveryJournalWireLimit); err != nil {
		return recoveryJournalRecord{}, false, err
	}
	hash, err := verifyRecoveryJournalRecord(client.publicKeys[record.SigningKey], record.SigningKey, client.instance, head.GenesisSequence, record.Previous, record)
	if err != nil || hash != head.GenesisHash || record.Envelope.Kind != "human_genesis" {
		return recoveryJournalRecord{}, false, errRecoveryJournalEvidence
	}
	return record, true, nil
}
