package app

import (
	"context"
	_ "embed"

	"github.com/jackc/pgx/v5"
)

//go:embed recovery_human_application.sql
var recoveryHumanApplicationSQL string

func recoveryHumanApplicationPresent(ctx context.Context, tx pgx.Tx) (bool, error) {
	var tables, functions int
	err := tx.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname='recovery_human_authority_application'),
 (SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.proname IN('guard_recovery_human_application','finish_recovery_human_application'))`).Scan(&tables, &functions)
	if err != nil {
		return false, err
	}
	if tables == 0 && functions == 0 {
		return false, nil
	}
	if tables != 1 || functions != 2 {
		return false, errRecoveryJournalEvidence
	}
	return true, nil
}

func validateRecoveryHumanApplication(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.recovery_human_authority_application IN SHARE ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return err
	}
	var valid bool
	err := tx.QueryRow(ctx, `SELECT c.relkind='r' AND c.relpersistence='p' AND c.relowner=current_user::regrole
 AND c.relowner=(SELECT relowner FROM pg_catalog.pg_class WHERE oid='public.recovery_journal_intents'::regclass)
 AND c.relrowsecurity AND c.relforcerowsecurity
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute x CROSS JOIN LATERAL pg_catalog.aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND (SELECT array_agg(attname::text ORDER BY attnum)=ARRAY['instance','boot','event_id','sequence','record_hash','transaction_id']
 AND array_agg(pg_catalog.format_type(atttypid,atttypmod) ORDER BY attnum)=ARRAY['text','text','text','bigint','bytea','xid8']
 AND bool_and(attnotnull AND NOT atthasdef AND attgenerated='' AND attidentity='') FROM pg_catalog.pg_attribute WHERE attrelid=c.oid AND attnum>0 AND NOT attisdropped)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attrdef WHERE adrelid=c.oid)
 AND (SELECT count(*)=1 AND bool_and(polname='application_owner' AND polcmd='*' AND polpermissive AND polroles=ARRAY[0::oid]
 AND pg_catalog.pg_get_expr(polqual,polrelid)='true' AND pg_catalog.pg_get_expr(polwithcheck,polrelid)='true') FROM pg_catalog.pg_policy WHERE polrelid=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint WHERE (conrelid=c.oid AND contype NOT IN('p','c','n','t')) OR(confrelid=c.oid AND contype='f'))
 AND (SELECT count(*)=1 AND bool_and(conname='human_application_must_finish' AND condeferrable AND condeferred)
 FROM pg_catalog.pg_constraint WHERE conrelid=c.oid AND contype='t')
 AND (SELECT count(*)=1 AND bool_and(k.conkey=ARRAY[1::smallint] AND k.convalidated AND k.conenforced AND NOT k.condeferrable
 AND i.indisvalid AND i.indisready AND i.indislive AND i.indisprimary AND i.indisunique AND i.indimmediate AND i.indnkeyatts=1 AND i.indnatts=1 AND i.indpred IS NULL AND i.indexprs IS NULL
 AND ic.relkind='i' AND ic.relpersistence='p' AND ic.relowner=c.relowner AND am.amname='btree'
 AND i.indcollation[0]=(SELECT attcollation FROM pg_catalog.pg_attribute WHERE attrelid=c.oid AND attnum=1) AND i.indoption[0]=0
 AND op.opcdefault AND op.opcintype='text'::regtype AND op.opcmethod=ic.relam)
 FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_index i ON i.indexrelid=k.conindid JOIN pg_catalog.pg_class ic ON ic.oid=i.indexrelid
 JOIN pg_catalog.pg_am am ON am.oid=ic.relam JOIN pg_catalog.pg_opclass op ON op.oid=i.indclass[0] WHERE k.conrelid=c.oid AND k.contype='p')
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_rewrite WHERE ev_class=c.oid)
 AND (SELECT count(*)=3 AND bool_and(tgenabled='A' AND NOT tgisinternal AND tgnargs=0 AND tgqual IS NULL AND cardinality(tgattr)=0 AND
 ((tgname='human_application_guard' AND tgtype=31 AND NOT tgdeferrable AND NOT tginitdeferred AND tgfoid='public.guard_recovery_human_application()'::regprocedure)
 OR(tgname='human_application_no_truncate' AND tgtype=34 AND NOT tgdeferrable AND NOT tginitdeferred AND tgfoid='public.guard_recovery_human_application()'::regprocedure)
 OR(tgname='human_application_must_finish' AND tgtype=5 AND tgdeferrable AND tginitdeferred AND tgfoid='public.finish_recovery_human_application()'::regprocedure)))
 FROM pg_catalog.pg_trigger WHERE tgrelid=c.oid)
 FROM pg_catalog.pg_class c WHERE c.oid=pg_catalog.to_regclass('public.recovery_human_authority_application')`).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errRecoveryJournalEvidence
	}
	// Compare parsed constraints against fixed expressions, not against a copy of
	// the admitted table's own definitions. The temporary probe never persists.
	if _, err = tx.Exec(ctx, `CREATE TEMP TABLE recovery_human_application_contract(instance text CHECK(instance ~ '^[0-9a-f]{32}$'),
 boot text CHECK(boot ~ '^[0-9a-f]{32}$') CHECK(boot<>repeat('0',32)),event_id text CHECK(event_id ~ '^[0-9a-f]{32}$'),
 sequence bigint CHECK(sequence>0),record_hash bytea CHECK(octet_length(record_hash)=32),transaction_id xid8 CHECK(transaction_id<>'0'::xid8)) ON COMMIT DROP`); err != nil {
		return err
	}
	err = tx.QueryRow(ctx, `WITH expected AS(SELECT pg_catalog.pg_get_expr(conbin,conrelid) expr FROM pg_catalog.pg_constraint WHERE conrelid='pg_temp.recovery_human_application_contract'::regclass AND contype='c'),
 actual AS(SELECT pg_catalog.pg_get_expr(conbin,conrelid) expr FROM pg_catalog.pg_constraint WHERE conrelid='public.recovery_human_authority_application'::regclass AND contype='c' AND convalidated AND conenforced)
 SELECT (SELECT count(*)=7 FROM actual) AND NOT EXISTS(SELECT expr FROM expected EXCEPT SELECT expr FROM actual) AND NOT EXISTS(SELECT expr FROM actual EXCEPT SELECT expr FROM expected)`).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errRecoveryJournalEvidence
	}
	if _, err = tx.Exec(ctx, `DROP TABLE pg_temp.recovery_human_application_contract`); err != nil {
		return err
	}
	for _, spec := range []struct{ name, label string }{{"guard_recovery_human_application", "$application$"}, {"finish_recovery_human_application", "$finished$"}} {
		body, err := membershipRecoveryFunctionBody(recoveryHumanApplicationSQL, spec.label)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT p.proowner=current_user::regrole AND NOT p.prosecdef AND NOT p.proisstrict AND p.prokind='f' AND p.provolatile='v' AND p.proparallel='u'
  AND NOT p.proretset AND NOT p.proleakproof AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.proargtypes=''::oidvector AND p.prorettype='trigger'::regtype
  AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql') AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND p.prosrc=$2
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
  FROM pg_catalog.pg_proc p WHERE p.oid=pg_catalog.to_regprocedure($1)`, "public."+spec.name+"()", body).Scan(&valid)
		if err != nil {
			return err
		}
		if !valid {
			return errRecoveryJournalEvidence
		}
	}
	return nil
}
