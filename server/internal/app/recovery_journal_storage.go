package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed recovery_journal_storage.sql
var recoveryJournalStorageSQL string

var errRecoveryJournalConflict = errors.New("recovery journal event already has different ciphertext")
var errRecoveryJournalHeadChanged = errors.New("recovery journal authorization head changed")

// This initializer is only for a separate journal database. It is intentionally
// absent from application migrations and cannot become a backup-local authority.
func initializeRecoveryJournalStorage(ctx context.Context, pool *pgxpool.Pool, instance, runtimeRole string) error {
	if !recoveryJournalHex(instance, 32) || runtimeRole == "" || len(runtimeRole) > 63 {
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
	var safe bool
	if err = tx.QueryRow(ctx, `SELECT current_user=session_user AND current_user<>$1
 AND NOT(owner.rolsuper OR owner.rolbypassrls OR owner.rolcreatedb OR owner.rolcreaterole OR owner.rolreplication)
 AND NOT pg_is_in_recovery() AND NOT current_setting('transaction_read_only')::boolean
 AND to_regclass('public.organizations') IS NULL AND to_regclass('public.app_config') IS NULL
 AND to_regclass('public.schema_migrations') IS NULL
 AND EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname=$1 AND r.rolcanlogin
 AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
 AND r.rolconnlimit BETWEEN 1 AND 4 AND NOT pg_has_role(r.oid,owner.oid,'MEMBER')
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members WHERE member=r.oid)
 AND NOT has_database_privilege(r.oid,current_database(),'CREATE') AND NOT has_schema_privilege(r.oid,'public','CREATE'))
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relkind IN('r','p') AND c.relname NOT IN('recovery_journal_identity','recovery_journal_records','recovery_journal_membership_profile','recovery_journal_human_genesis'))
 FROM pg_roles owner WHERE owner.rolname=current_user`, runtimeRole).Scan(&safe); err != nil || !safe {
		return errors.New("recovery journal requires a separate database and restricted principals")
	}
	if _, err = tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,pg_temp; SET LOCAL timezone='UTC'`); err != nil {
		return err
	}
	existing, err := preflightRecoveryJournalStorage(ctx, tx, instance, runtimeRole)
	if err != nil {
		return err
	}
	if existing {
		return tx.Commit(ctx)
	}
	if _, err = tx.Exec(ctx, recoveryJournalStorageSQL); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, recoveryJournalHumanGenesisSQL); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.recovery_journal_identity(singleton,instance) VALUES(true,$1) ON CONFLICT(singleton) DO NOTHING`, instance); err != nil {
		return err
	}
	var installed string
	if err = tx.QueryRow(ctx, `SELECT instance FROM public.recovery_journal_identity WHERE singleton`).Scan(&installed); err != nil || installed != instance {
		return errors.New("recovery journal instance does not match its durable identity")
	}
	role := pgx.Identifier{runtimeRole}.Sanitize()
	if _, err = tx.Exec(ctx, `REVOKE ALL ON public.recovery_journal_identity,public.recovery_journal_records,public.recovery_journal_membership_profile,public.recovery_journal_human_genesis FROM `+role+`;
 GRANT SELECT ON public.recovery_journal_identity,public.recovery_journal_membership_profile,public.recovery_journal_human_genesis TO `+role+`;
 GRANT SELECT,INSERT ON public.recovery_journal_records TO `+role+`;
 REVOKE ALL ON FUNCTION public.require_recovery_journal_append(),public.refuse_recovery_journal_rewrite(),public.capture_recovery_journal_membership_profile(),public.capture_recovery_journal_human_genesis() FROM `+role); err != nil {
		return err
	}
	if err = validateRecoveryJournalCatalog(ctx, tx, runtimeRole); err != nil {
		return err
	}
	if err = validateRecoveryJournalConstraints(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func validateRecoveryJournalConstraints(ctx context.Context, tx pgx.Tx) error {
	for _, spec := range []struct {
		table  string
		checks []string
	}{
		{"recovery_journal_identity", []string{`singleton`, `instance ~ '^[0-9a-f]{32}$'`}},
		{"recovery_journal_records", []string{
			`sequence>0`, `event_id ~ '^[0-9a-f]{32}$'`, `signing_key ~ '^[0-9a-f]{32}$'`,
			`octet_length(record) BETWEEN 2 AND 65536`, `octet_length(record_hash)=32`, `isfinite(created_at)`,
			`record_hash=sha256(convert_to('milvago/recovery/hash/v1','UTF8')||decode('00','hex')||record)`,
			`((convert_from(record,'UTF8')::jsonb)->'envelope'->>'instance') IS NOT DISTINCT FROM instance`,
			`((convert_from(record,'UTF8')::jsonb)->'envelope'->>'event') IS NOT DISTINCT FROM event_id`,
			`((convert_from(record,'UTF8')::jsonb)->>'signing_key') IS NOT DISTINCT FROM signing_key`,
			`(((convert_from(record,'UTF8')::jsonb)->>'sequence')::bigint) IS NOT DISTINCT FROM sequence`,
		}},
		{"recovery_journal_membership_profile", []string{
			`instance ~ '^[0-9a-f]{32}$'`, `sequence>0`, `octet_length(record) BETWEEN 2 AND 65536`, `octet_length(record_hash)=32`,
			`record_hash=sha256(convert_to('milvago/recovery/hash/v1','UTF8')||decode('00','hex')||record)`,
			`((convert_from(record,'UTF8')::jsonb)->'envelope'->>'instance') IS NOT DISTINCT FROM instance`,
			`(((convert_from(record,'UTF8')::jsonb)->>'sequence')::bigint) IS NOT DISTINCT FROM sequence`,
			`((convert_from(record,'UTF8')::jsonb)->'envelope'->>'kind') IS NOT DISTINCT FROM 'membership_profile'`,
		}},
		{"recovery_journal_human_genesis", []string{
			`instance ~ '^[0-9a-f]{32}$'`, `sequence>0`, `octet_length(record) BETWEEN 2 AND 65536`, `octet_length(record_hash)=32`,
			`record_hash=sha256(convert_to('milvago/recovery/hash/v1','UTF8')||decode('00','hex')||record)`,
			`((convert_from(record,'UTF8')::jsonb)->'envelope'->>'instance') IS NOT DISTINCT FROM instance`,
			`(((convert_from(record,'UTF8')::jsonb)->>'sequence')::bigint) IS NOT DISTINCT FROM sequence`,
			`((convert_from(record,'UTF8')::jsonb)->'envelope'->>'kind') IS NOT DISTINCT FROM 'human_genesis'`,
		}},
	} {
		if _, err := tx.Exec(ctx, `CREATE TEMP TABLE milvago_recovery_contract (LIKE `+pgx.Identifier{"public", spec.table}.Sanitize()+`) ON COMMIT DROP`); err != nil {
			return err
		}
		for _, check := range spec.checks {
			if _, err := tx.Exec(ctx, `ALTER TABLE pg_temp.milvago_recovery_contract ADD CHECK (`+check+`)`); err != nil {
				return err
			}
		}
		var valid bool
		if err := tx.QueryRow(ctx, `WITH expected AS(SELECT pg_get_expr(conbin,conrelid) expr FROM pg_constraint
 WHERE conrelid='pg_temp.milvago_recovery_contract'::regclass AND contype='c'), actual AS(
 SELECT pg_get_expr(conbin,conrelid) expr FROM pg_constraint WHERE conrelid=to_regclass($1) AND contype='c')
 SELECT NOT EXISTS(SELECT expr FROM expected EXCEPT SELECT expr FROM actual)
 AND NOT EXISTS(SELECT expr FROM actual EXCEPT SELECT expr FROM expected)
 AND (SELECT count(*)=(SELECT count(*) FROM expected) AND bool_and(convalidated AND conenforced)
 FROM pg_constraint WHERE conrelid=to_regclass($1) AND contype='c')`, "public."+spec.table).Scan(&valid); err != nil || !valid {
			return errors.New("recovery journal has incompatible durable constraints")
		}
		if _, err := tx.Exec(ctx, `DROP TABLE pg_temp.milvago_recovery_contract`); err != nil {
			return err
		}
	}
	return nil
}

type recoveryJournalStore struct {
	pool       *pgxpool.Pool
	instance   string
	signingKey string
	privateKey ed25519.PrivateKey
	publicKeys map[string]ed25519.PublicKey
}

func validateRecoveryJournalCatalog(ctx context.Context, tx pgx.Tx, runtimeRole string) error {
	return validateRecoveryJournalCatalogContract(ctx, tx, runtimeRole, recoveryJournalStorageSQL)
}

func validateRecoveryJournalCatalogContract(ctx context.Context, tx pgx.Tx, runtimeRole, source string) error {
	if err := validateRecoveryJournalGuardBodies(ctx, tx, source); err != nil {
		return err
	}
	var valid bool
	err := tx.QueryRow(ctx, `WITH roots AS(SELECT c.* FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relname IN('recovery_journal_identity','recovery_journal_records'))
 SELECT (SELECT count(*)=2 AND bool_and(c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND c.relowner=(SELECT relowner FROM roots WHERE relname='recovery_journal_identity')
 AND NOT pg_has_role($1::regrole,c.relowner,'MEMBER')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner
 AND NOT(a.grantee=$1::regrole AND NOT a.is_grantable AND (a.privilege_type='SELECT' OR(c.relname='recovery_journal_records' AND a.privilege_type='INSERT'))))
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)) FROM roots c)
 AND (SELECT count(*)=2 FROM pg_policy p JOIN roots r ON r.oid=p.polrelid)
 AND (SELECT count(*)=2 FROM pg_policy p JOIN roots r ON r.oid=p.polrelid WHERE p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
 AND CASE WHEN r.relname='recovery_journal_identity' THEN p.polname='configured_instance' AND pg_get_expr(p.polqual,p.polrelid)='true' AND pg_get_expr(p.polwithcheck,p.polrelid)='true'
 ELSE p.polname='instance_scope' AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)
 AND regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g')=$2 END)
 AND NOT EXISTS(SELECT 1 FROM pg_policy p JOIN roots r ON r.oid=p.polrelid WHERE p.polname NOT IN('configured_instance','instance_scope'))
 AND (SELECT count(*)=3 AND bool_and(t.tgenabled='O' AND t.tgnargs=0 AND t.tgqual IS NULL AND cardinality(t.tgattr)=0 AND NOT t.tgdeferrable
 AND ((t.tgname='recovery_journal_append' AND t.tgtype=7 AND t.tgfoid=to_regprocedure('public.require_recovery_journal_append()'))
 OR(t.tgname='recovery_journal_no_rewrite' AND t.tgtype=27 AND t.tgfoid=to_regprocedure('public.refuse_recovery_journal_rewrite()'))
 OR(t.tgname='recovery_journal_no_truncate' AND t.tgtype=34 AND t.tgfoid=to_regprocedure('public.refuse_recovery_journal_rewrite()'))))
 FROM pg_trigger t JOIN roots r ON r.oid=t.tgrelid WHERE NOT t.tgisinternal AND r.relname='recovery_journal_records' AND t.tgname NOT IN('recovery_journal_profile_capture','recovery_journal_genesis_capture'))
 AND NOT EXISTS(SELECT 1 FROM pg_trigger t JOIN roots r ON r.oid=t.tgrelid WHERE NOT t.tgisinternal AND r.relname='recovery_journal_identity')
 AND (SELECT count(*)=2 AND bool_and(p.proowner=(SELECT relowner FROM roots WHERE relname='recovery_journal_identity')
 AND NOT p.prosecdef AND p.provolatile='v' AND p.proparallel='u' AND NOT p.proisstrict AND NOT p.proretset AND p.prorettype='trigger'::regtype
 AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))
 FROM pg_proc p WHERE p.oid IN(to_regprocedure('public.require_recovery_journal_append()'),to_regprocedure('public.refuse_recovery_journal_rewrite()')))
 AND NOT EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f' AND confrelid='public.recovery_journal_records'::regclass)
 AND NOT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid IN(SELECT oid FROM roots) OR inhparent IN(SELECT oid FROM roots))
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class IN(SELECT oid FROM roots))`, runtimeRole,
		`instance=NULLIFcurrent_setting'milvago.recovery_instance'::text,true,''::text`).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("recovery journal has incompatible ownership, policy, hooks or grants")
	}
	for _, spec := range []struct {
		table   string
		columns []string
		kinds   []string
	}{
		{"recovery_journal_identity", []string{"singleton", "instance"}, []string{"boolean", "text"}},
		{"recovery_journal_records", []string{"instance", "sequence", "event_id", "signing_key", "record", "record_hash", "created_at"}, []string{"text", "bigint", "text", "text", "bytea", "bytea", "timestamp with time zone"}},
	} {
		if err := tx.QueryRow(ctx, `SELECT array_agg(attname::text ORDER BY attnum)=$2::text[]
 AND array_agg(format_type(atttypid,atttypmod) ORDER BY attnum)=$3::text[] AND bool_and(attnotnull AND attgenerated='' AND attidentity='')
 AND bool_and(CASE WHEN $1='recovery_journal_identity' AND attname='singleton' THEN coalesce(pg_get_expr(d.adbin,d.adrelid)='true',false)
 WHEN $1='recovery_journal_records' AND attname='created_at' THEN coalesce(pg_get_expr(d.adbin,d.adrelid)='clock_timestamp()',false)
 ELSE d.oid IS NULL END)
 FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE a.attrelid=to_regclass('public.'||$1) AND attnum>0 AND NOT attisdropped`, spec.table, spec.columns, spec.kinds).Scan(&valid); err != nil || !valid {
			return errors.New("recovery journal has incompatible durable columns")
		}
	}
	for _, key := range []struct {
		table, kind string
		columns     []string
	}{
		{"recovery_journal_identity", "p", []string{"singleton"}},
		{"recovery_journal_identity", "u", []string{"instance"}},
		{"recovery_journal_records", "p", []string{"instance", "sequence"}},
		{"recovery_journal_records", "u", []string{"instance", "event_id"}},
	} {
		if err := tx.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(k.convalidated AND NOT k.condeferrable
 AND i.indisvalid AND i.indisready AND i.indisunique AND i.indisprimary=($2='p')
 AND i.indnkeyatts=cardinality($3::text[]) AND i.indnatts=cardinality($3::text[]) AND i.indpred IS NULL AND i.indexprs IS NULL
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n)
 JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=p.attnum ORDER BY p.n)=$3::text[])
 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=to_regclass('public.'||$1) AND k.contype=$2::"char"`, key.table, key.kind, key.columns).Scan(&valid); err != nil || !valid {
			return errors.New("recovery journal has incompatible unique keys")
		}
	}
	if err := tx.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(k.convalidated AND NOT k.condeferrable
 AND k.confrelid='public.recovery_journal_identity'::regclass AND k.confdeltype='a' AND k.confupdtype='a' AND k.confmatchtype='s'
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['instance']
 AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['instance'])
 FROM pg_constraint k WHERE k.conrelid='public.recovery_journal_records'::regclass AND k.contype='f'`).Scan(&valid); err != nil || !valid {
		return errors.New("recovery journal has incompatible instance authority")
	}
	if err := validateRecoveryJournalMembershipProfileCatalog(ctx, tx, runtimeRole); err != nil {
		return err
	}
	return validateRecoveryJournalHumanGenesisCatalog(ctx, tx, runtimeRole)
}

func (store *recoveryJournalStore) begin(ctx context.Context) (pgx.Tx, error) {
	if store.pool == nil || !recoveryJournalHex(store.instance, 32) || !recoveryJournalHex(store.signingKey, 32) || !validRecoveryJournalSigningKey(store.privateKey) ||
		len(store.publicKeys) < 1 || len(store.publicKeys) > recoveryJournalKeyLimit || !bytes.Equal(store.publicKeys[store.signingKey], store.privateKey.Public().(ed25519.PublicKey)) {
		return nil, errRecoveryJournalEvidence
	}
	tx, err := beginDatabaseTxOptions(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	fail := func(err error) (pgx.Tx, error) {
		rollbackReadmodelWork(tx)
		return nil, err
	}
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return fail(err)
	}
	if _, err = tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,pg_temp; SET LOCAL timezone='UTC'`); err != nil {
		return fail(err)
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, store.instance); err != nil {
		return fail(err)
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE public.recovery_journal_records IN ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return fail(err)
	}
	var safe bool
	if err = tx.QueryRow(ctx, `SELECT current_user=session_user AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
 AND NOT pg_is_in_recovery() AND NOT current_setting('transaction_read_only')::boolean
 AND current_setting('synchronous_commit') IN('on','remote_apply') AND current_setting('fsync')='on' AND current_setting('full_page_writes')='on'
 AND to_regclass('public.organizations') IS NULL AND to_regclass('public.app_config') IS NULL AND to_regclass('public.schema_migrations') IS NULL
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN('r','p')
 AND c.relname NOT IN('recovery_journal_identity','recovery_journal_records','recovery_journal_membership_profile','recovery_journal_human_genesis'))
 AND NOT has_table_privilege(current_user,'public.recovery_journal_records','UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN')
 AND NOT has_any_column_privilege(current_user,'public.recovery_journal_records','UPDATE,REFERENCES')
 AND NOT EXISTS(SELECT 1 FROM pg_class WHERE oid='public.recovery_journal_records'::regclass AND relowner=r.oid)
 AND (SELECT count(*)=1 AND bool_and(instance=$1) FROM public.recovery_journal_identity)
 FROM pg_roles r WHERE r.rolname=current_user`, store.instance).Scan(&safe); err != nil || !safe {
		return fail(errors.New("recovery journal storage authority is unavailable"))
	}
	var principal string
	if err = tx.QueryRow(ctx, `SELECT current_user`).Scan(&principal); err != nil {
		return fail(err)
	}
	if err = validateRecoveryJournalCatalog(ctx, tx, principal); err != nil {
		return fail(err)
	}
	return tx, nil
}

func (store *recoveryJournalStore) checkedRecord(wire, storedHash []byte, sequence uint64) (recoveryJournalRecord, string, error) {
	var record recoveryJournalRecord
	if err := decodeRecoveryJournalJSON(wire, &record); err != nil || len(storedHash) != 32 {
		return record, "", errRecoveryJournalEvidence
	}
	hash, err := verifyRecoveryJournalRecord(store.publicKeys[record.SigningKey], record.SigningKey, store.instance, sequence, record.Previous, record)
	if err != nil || hash != hex.EncodeToString(storedHash) {
		return recoveryJournalRecord{}, "", errRecoveryJournalEvidence
	}
	return record, hash, nil
}

func (store *recoveryJournalStore) last(ctx context.Context, tx pgx.Tx) (uint64, string, error) {
	var wire, hash []byte
	var sequence uint64
	err := tx.QueryRow(ctx, `SELECT sequence,record,record_hash FROM public.recovery_journal_records WHERE instance=$1 ORDER BY sequence DESC LIMIT 1`, store.instance).Scan(&sequence, &wire, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, recoveryJournalRootHash, nil
	}
	if err != nil {
		return 0, "", err
	}
	_, digest, err := store.checkedRecord(wire, hash, sequence)
	return sequence, digest, err
}

// A durable acknowledgement of earlier local WAL needs a transaction
// that itself participates in synchronous commit. The marker has no payload
// or identifiers and does not alter the immutable signed chain.
func confirmRecoveryJournalWAL(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_catalog.pg_logical_emit_message(true,'milvago.recovery-ack.v1',''::bytea)`)
	return err
}

func (store *recoveryJournalStore) append(ctx context.Context, event recoveryJournalEnvelope) (recoveryJournalRecord, error) {
	return store.appendCandidate(ctx, event, "")
}

func (store *recoveryJournalStore) appendCandidate(ctx context.Context, event recoveryJournalEnvelope, challenge string) (recoveryJournalRecord, error) {
	if !event.valid() || event.Instance != store.instance {
		return recoveryJournalRecord{}, errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := store.begin(ctx)
	if err != nil {
		return recoveryJournalRecord{}, err
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('milvago/recovery/journal/'||$1,0))`, store.instance); err != nil {
		return recoveryJournalRecord{}, err
	}
	var wire, storedHash []byte
	var existingSequence uint64
	err = tx.QueryRow(ctx, `SELECT sequence,record,record_hash FROM public.recovery_journal_records WHERE instance=$1 AND event_id=$2`, store.instance, event.EventID).Scan(&existingSequence, &wire, &storedHash)
	if err == nil {
		existing, _, verifyErr := store.checkedRecord(wire, storedHash, existingSequence)
		if verifyErr != nil {
			return recoveryJournalRecord{}, verifyErr
		}
		wanted, _ := json.Marshal(event)
		actual, _ := json.Marshal(existing.Envelope)
		if !bytes.Equal(wanted, actual) {
			return recoveryJournalRecord{}, errRecoveryJournalConflict
		}
		// A previous attempt may have committed locally but failed to receive
		// its synchronous replication acknowledgement. Read-only COMMIT would
		// not wait. Emit a transactional, payload-free WAL marker after the
		// verified record so this commit covers the preceding WAL on this timeline.
		if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
			return recoveryJournalRecord{}, err
		}
		if err = tx.Commit(ctx); err != nil {
			return recoveryJournalRecord{}, err
		}
		return existing, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return recoveryJournalRecord{}, err
	}
	sequence, previous, err := store.last(ctx, tx)
	if err != nil || sequence >= math.MaxInt64 {
		return recoveryJournalRecord{}, errRecoveryJournalEvidence
	}
	if !event.follows(sequence, previous) {
		if challenge != "" && sequence >= event.ExpectedSequence {
			// A visible head alone is insufficient after an uncertain synchronous
			// acknowledgement. Confirm its WAL before signing a permanent refusal.
			if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
				return recoveryJournalRecord{}, err
			}
			if err = tx.Commit(ctx); err != nil {
				return recoveryJournalRecord{}, err
			}
			proof, err := signRecoveryJournalConditionalRejection(store.privateKey, store.signingKey, event, sequence, previous, challenge, time.Now())
			if err != nil {
				return recoveryJournalRecord{}, err
			}
			return recoveryJournalRecord{}, &recoveryJournalDecisionRejected{proof: proof}
		}
		return recoveryJournalRecord{}, errRecoveryJournalHeadChanged
	}
	if event.Kind == "membership_profile" {
		_, found, err := store.membershipProfileInTx(ctx, tx)
		if err != nil {
			return recoveryJournalRecord{}, err
		}
		if found {
			return recoveryJournalRecord{}, errRecoveryJournalConflict
		}
	}
	if event.Kind == "human_graph_chunk" {
		_, found, err := store.membershipProfileInTx(ctx, tx)
		if err != nil || !found {
			return recoveryJournalRecord{}, errRecoveryJournalEvidence
		}
	}
	if event.Kind == "human_genesis" || event.Kind == "human_change" {
		_, profileFound, err := store.membershipProfileInTx(ctx, tx)
		if err != nil || !profileFound {
			return recoveryJournalRecord{}, errRecoveryJournalEvidence
		}
		_, found, err := store.humanGenesisInTx(ctx, tx)
		if err != nil {
			return recoveryJournalRecord{}, err
		}
		if event.Kind == "human_change" && !found {
			return recoveryJournalRecord{}, errRecoveryJournalEvidence
		}
		if event.Kind == "human_genesis" && found {
			return recoveryJournalRecord{}, errRecoveryJournalConflict
		}
	}
	record, err := signRecoveryJournalRecord(store.privateKey, recoveryJournalRecord{Envelope: event, SigningKey: store.signingKey, Sequence: sequence + 1, Previous: previous})
	if err != nil {
		return recoveryJournalRecord{}, err
	}
	digest, err := verifyRecoveryJournalRecord(store.publicKeys[store.signingKey], store.signingKey, store.instance, record.Sequence, previous, record)
	if err != nil {
		return recoveryJournalRecord{}, err
	}
	wire, err = json.Marshal(record)
	if err != nil {
		return recoveryJournalRecord{}, errRecoveryJournalEvidence
	}
	hash, err := hex.DecodeString(digest)
	if err != nil {
		return recoveryJournalRecord{}, errRecoveryJournalEvidence
	}
	var persisted []byte
	if err = tx.QueryRow(ctx, `INSERT INTO public.recovery_journal_records(instance,sequence,event_id,signing_key,record,record_hash)
 VALUES($1,$2,$3,$4,$5,$6) RETURNING record`, store.instance, record.Sequence, event.EventID, store.signingKey, wire, hash).Scan(&persisted); err != nil {
		return recoveryJournalRecord{}, err
	}
	if !bytes.Equal(persisted, wire) {
		return recoveryJournalRecord{}, errRecoveryJournalEvidence
	}
	if err = tx.Commit(ctx); err != nil {
		return recoveryJournalRecord{}, err
	}
	return record, nil
}
