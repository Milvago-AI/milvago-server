package app

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/hex"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

//go:embed recovery_human_replay_cache.sql
var recoveryHumanReplayCacheSQL string

func initializeRecoveryHumanReplayCache(ctx context.Context, tx pgx.Tx) error {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.recovery_human_replay_cache') IS NOT NULL`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if _, err := tx.Exec(ctx, recoveryHumanReplayCacheSQL); err != nil {
			return err
		}
	}
	return validateRecoveryHumanReplayCache(ctx, tx)
}

func validateRecoveryHumanReplayCache(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.recovery_human_replay_cache IN SHARE UPDATE EXCLUSIVE MODE NOWAIT`); err != nil {
		return err
	}
	body, err := membershipRecoveryFunctionBody(recoveryHumanReplayCacheSQL, "$cache$")
	if err != nil {
		return err
	}
	var valid bool
	err = tx.QueryRow(ctx, `SELECT c.relkind='r' AND c.relpersistence='p' AND c.relowner=current_user::regrole AND c.relrowsecurity AND c.relforcerowsecurity
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND (SELECT array_agg(attname::text ORDER BY attnum)=ARRAY['instance','part','sequence','record','record_hash']
 AND array_agg(format_type(atttypid,atttypmod) ORDER BY attnum)=ARRAY['text','integer','bigint','bytea','bytea']
 AND bool_and(attnotnull AND attgenerated='' AND attidentity='' AND NOT atthasdef)
 FROM pg_attribute WHERE attrelid=c.oid AND attnum>0 AND NOT attisdropped)
 AND (SELECT count(*)=1 AND bool_and(p.polname='instance_scope' AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
 AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)
 AND regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g')=$1) FROM pg_policy p WHERE p.polrelid=c.oid)
 AND (SELECT count(*)=5 AND bool_and(convalidated AND conenforced) FROM pg_constraint WHERE conrelid=c.oid AND contype='c')
 AND (SELECT count(*)=1 AND bool_and(k.convalidated AND NOT k.condeferrable AND k.conkey=ARRAY[1::smallint,2::smallint]
 AND i.indisvalid AND i.indisready AND i.indisunique AND i.indisprimary AND i.indnkeyatts=2 AND i.indnatts=2
 AND i.indexprs IS NULL AND i.indpred IS NULL) FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype='p')
 AND NOT EXISTS(SELECT 1 FROM pg_constraint WHERE (conrelid=c.oid AND contype IN('f','u','x')) OR (confrelid=c.oid AND contype='f'))
 AND NOT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class=c.oid)
 AND (SELECT count(*)=2 AND bool_and(t.tgenabled='A' AND t.tgnargs=0 AND t.tgqual IS NULL AND cardinality(t.tgattr)=0 AND NOT t.tgdeferrable
 AND t.tgfoid=to_regprocedure('public.refuse_recovery_human_replay_cache_change()')
 AND ((t.tgname='recovery_human_replay_cache_no_rewrite' AND t.tgtype=27) OR(t.tgname='recovery_human_replay_cache_no_truncate' AND t.tgtype=34)))
 FROM pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal)
 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('public.refuse_recovery_human_replay_cache_change()')
 AND p.proowner=c.relowner AND NOT p.prosecdef AND NOT p.proisstrict AND NOT p.proretset AND p.prorettype='trigger'::regtype
 AND p.provolatile='v' AND p.proparallel='u' AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND p.prosrc=$2
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))
 FROM pg_class c WHERE c.oid=to_regclass('public.recovery_human_replay_cache')`,
		`instance=NULLIFcurrent_setting'milvago.recovery_instance'::text,true,''::text`, body).Scan(&valid)
	if err != nil || !valid {
		return errRecoveryJournalEvidence
	}
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE milvago_human_replay_cache_contract (LIKE public.recovery_human_replay_cache) ON COMMIT DROP`); err != nil {
		return err
	}
	for _, check := range []string{`instance ~ '^[0-9a-f]{32}$'`, `part BETWEEN -1 AND 2047`, `sequence>0`, `octet_length(record) BETWEEN 2 AND 65536`, `octet_length(record_hash)=32`} {
		if _, err := tx.Exec(ctx, `ALTER TABLE pg_temp.milvago_human_replay_cache_contract ADD CHECK (`+check+`)`); err != nil {
			return err
		}
	}
	if err := tx.QueryRow(ctx, `WITH expected AS(SELECT pg_get_expr(conbin,conrelid) expr FROM pg_constraint
 WHERE conrelid='pg_temp.milvago_human_replay_cache_contract'::regclass AND contype='c'), actual AS(
 SELECT pg_get_expr(conbin,conrelid) expr FROM pg_constraint WHERE conrelid='public.recovery_human_replay_cache'::regclass AND contype='c' AND convalidated AND conenforced)
 SELECT NOT EXISTS(SELECT expr FROM expected EXCEPT SELECT expr FROM actual)
 AND NOT EXISTS(SELECT expr FROM actual EXCEPT SELECT expr FROM expected)`).Scan(&valid); err != nil || !valid {
		return errRecoveryJournalEvidence
	}
	_, err = tx.Exec(ctx, `DROP TABLE pg_temp.milvago_human_replay_cache_contract`)
	return err
}

// The singleton checkpoint fixes the instance. The primary key and part bound
// limit its cache to one genesis receipt and 2048 signed encrypted fragments.
func (target *recoveryJournalPostgresTarget) cachedHumanRecord(ctx context.Context, tx pgx.Tx, part int) (recoveryJournalRecord, string, error) {
	var sequence uint64
	var wire, saved []byte
	err := tx.QueryRow(ctx, `SELECT sequence,CASE WHEN octet_length(record) BETWEEN 2 AND 65536 THEN record END,record_hash
 FROM ONLY public.recovery_human_replay_cache WHERE instance=$1 AND part=$2`, target.instance, part).Scan(&sequence, &wire, &saved)
	if err != nil {
		return recoveryJournalRecord{}, "", err
	}
	var record recoveryJournalRecord
	if decodeRecoveryJournalJSON(wire, &record) != nil {
		return recoveryJournalRecord{}, "", errRecoveryJournalEvidence
	}
	digest, err := verifyRecoveryJournalRecord(target.publicKeys[record.SigningKey], record.SigningKey, target.instance, sequence, record.Previous, record)
	if err != nil || digest != hex.EncodeToString(saved) || (part == -1 && record.Envelope.Kind != "human_genesis") || (part >= 0 && record.Envelope.Kind != "human_graph_chunk") {
		return recoveryJournalRecord{}, "", errRecoveryJournalEvidence
	}
	return record, digest, nil
}

func (target *recoveryJournalPostgresTarget) cacheHumanRecord(ctx context.Context, tx pgx.Tx, part int, record recoveryJournalRecord, digest string) error {
	wire, err := json.Marshal(record)
	if err != nil || len(wire) > recoveryJournalWireLimit {
		return errRecoveryJournalEvidence
	}
	hash, err := hex.DecodeString(digest)
	if err != nil {
		return errRecoveryJournalEvidence
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.recovery_human_replay_cache(instance,part,sequence,record,record_hash)
 VALUES($1,$2,$3,$4,$5) ON CONFLICT(instance,part) DO NOTHING`, target.instance, part, record.Sequence, wire, hash); err != nil {
		return err
	}
	saved, savedHash, err := target.cachedHumanRecord(ctx, tx, part)
	if err != nil || savedHash != digest {
		return errRecoveryJournalEvidence
	}
	encoded, err := json.Marshal(saved)
	if err != nil || !bytes.Equal(encoded, wire) {
		return errRecoveryJournalEvidence
	}
	return nil
}

func (target *recoveryJournalPostgresTarget) checkHumanReplayIncomplete(ctx context.Context, tx pgx.Tx, head *recoveryJournalHead) error {
	var pending bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ONLY public.recovery_human_replay_cache WHERE instance=$1)`, target.instance).Scan(&pending); err != nil {
		return err
	}
	// Caching is not application of authority. Until the atomic graph application
	// and its durable binding exist, neither a receipt nor a callback can serve.
	if pending || (head != nil && head.GenesisSequence != 0) {
		return errRecoveryJournalEvidence
	}
	return nil
}
