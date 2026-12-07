package app

import (
	"context"

	"github.com/jackc/pgx/v5"
)

type recoveryOrganizationSeed struct {
	name, target, source, delimiter, columns string
	settings                                 []string
}

// Recovery replaces human authority while the serving gate stays closed. Native
// organization seeds may run only with their exact private function and target
// contracts; recognizing a trigger name alone would permit an unrelated writer.
func recoveryOrganizationSeedTriggers(ctx context.Context, tx pgx.Tx) ([]uint32, error) {
	seeds := []recoveryOrganizationSeed{
		{"start_discovery_observation_coverage", "discovery_observation_coverage", discoveryObservationStorageSQL, "$coverage$",
			`organization_id uuid PRIMARY KEY, covered_from timestamptz NOT NULL CHECK(isfinite(covered_from))`,
			[]string{"search_path=pg_catalog, pg_temp", "plan_cache_mode=force_custom_plan", "jit=off"}},
		{"seed_identity_binding_bootstrap", "identity_binding_bootstrap", identityBindingBootstrapSQL, "$seed$",
			`organization_id uuid PRIMARY KEY, device_id uuid NOT NULL, cursor_set boolean NOT NULL, complete boolean NOT NULL,
 identity_days integer NOT NULL CHECK(identity_days BETWEEN 7 AND 1095),
 started_at timestamptz NOT NULL CHECK(isfinite(started_at)), updated_at timestamptz NOT NULL CHECK(isfinite(updated_at))`,
			[]string{"search_path=pg_catalog, pg_temp", "plan_cache_mode=auto", "jit=off"}},
		{"seed_presence_snapshot", "readmodel_presence_snapshots", readmodelSnapshotSQL, "$seed$",
			`organization_id uuid PRIMARY KEY, retention_days integer CHECK(retention_days BETWEEN 1 AND 1095),
 identity_days integer CHECK(identity_days BETWEEN 7 AND 1095), window_days integer CHECK(window_days BETWEEN 1 AND 31),
 as_of timestamptz NOT NULL DEFAULT '-infinity', valid_until timestamptz NOT NULL DEFAULT '-infinity',
 fact_valid_until timestamptz NOT NULL DEFAULT '-infinity', source_snapshot pg_snapshot,
 payload jsonb NOT NULL DEFAULT '[]' CHECK(jsonb_typeof(payload)='array' AND jsonb_array_length(payload)<=256 AND octet_length(payload::text)<=131072),
 expirations jsonb NOT NULL DEFAULT '{}' CHECK(jsonb_typeof(expirations)='object' AND octet_length(expirations::text)<=4194304),
 row_store boolean NOT NULL DEFAULT false, published_once boolean NOT NULL DEFAULT false, identity_cutoff timestamptz NOT NULL DEFAULT '-infinity'`,
			[]string{"search_path=pg_catalog"}},
	}
	seeds = append(seeds, additionalRecoveryOrganizationSeeds()...)
	allowed := make([]uint32, 0, len(seeds))
	for _, item := range seeds {
		var present bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_trigger
 WHERE tgrelid='public.organizations'::regclass AND tgname=$1 AND NOT tgisinternal)`, item.name).Scan(&present); err != nil {
			return nil, err
		}
		if !present {
			continue
		}
		body, err := membershipRecoveryFunctionBody(item.source, item.delimiter)
		if err != nil {
			return nil, err
		}
		var oid uint32
		var valid bool
		err = tx.QueryRow(ctx, `SELECT t.oid,
 t.tgenabled='O' AND t.tgtype=5 AND t.tgnargs=0 AND octet_length(t.tgargs)=0
 AND t.tgqual IS NULL AND cardinality(t.tgattr)=0 AND NOT t.tgdeferrable AND NOT t.tginitdeferred
 AND t.tgconstraint=0 AND t.tgparentid=0 AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
 AND t.tgfoid=pg_catalog.to_regprocedure($2)
 AND p.proowner=current_user::regrole AND p.prosecdef AND NOT p.proisstrict AND NOT p.proretset AND NOT p.proleakproof
 AND p.prokind='f' AND p.prorettype='trigger'::regtype AND p.provolatile='v' AND p.proparallel='u'
 AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.proargtypes=''::oidvector
 AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
 AND p.proconfig COLLATE "C"=$3::text[] COLLATE "C" AND p.prosrc COLLATE "C"=$4 COLLATE "C"
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
 WHERE t.tgrelid='public.organizations'::regclass AND t.tgname=$1 AND NOT t.tgisinternal`,
			item.name, "public."+item.name+"()", item.settings, body).Scan(&oid, &valid)
		if err != nil || !valid {
			return nil, errRecoveryJournalEvidence
		}
		// Table locks also prevent a concurrent target DDL change before its seed
		// runs in this transaction. Unknown defaults, policies, indexes and hooks
		// must not turn a recognized function into another authority writer.
		if _, err := tx.Exec(ctx, `LOCK TABLE ONLY `+pgx.Identifier{"public", item.target}.Sanitize()+` IN SHARE MODE NOWAIT`); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `CREATE TEMP TABLE milvago_recovery_seed_contract (`+item.columns+`) ON COMMIT DROP`); err != nil {
			return nil, err
		}
		err = tx.QueryRow(ctx, `WITH actual AS (
 SELECT a.attnum,a.attname,a.atttypid,a.atttypmod,a.attnotnull,a.attcollation,a.attgenerated,a.attidentity,
 pg_catalog.pg_get_expr(d.adbin,d.adrelid) COLLATE "C" AS expression
 FROM pg_catalog.pg_attribute a LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE a.attrelid=pg_catalog.to_regclass($1) AND a.attnum>0 AND NOT a.attisdropped), expected AS (
 SELECT a.attnum,a.attname,a.atttypid,a.atttypmod,a.attnotnull,a.attcollation,a.attgenerated,a.attidentity,
 pg_catalog.pg_get_expr(d.adbin,d.adrelid) COLLATE "C" AS expression
 FROM pg_catalog.pg_attribute a LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE a.attrelid='pg_temp.milvago_recovery_seed_contract'::regclass AND a.attnum>0 AND NOT a.attisdropped),
 ac AS (SELECT pg_catalog.pg_get_expr(conbin,conrelid) COLLATE "C" expression FROM pg_catalog.pg_constraint
 WHERE conrelid=pg_catalog.to_regclass($1) AND contype='c'),
 ec AS (SELECT pg_catalog.pg_get_expr(conbin,conrelid) COLLATE "C" expression FROM pg_catalog.pg_constraint
 WHERE conrelid='pg_temp.milvago_recovery_seed_contract'::regclass AND contype='c')
 SELECT c.relkind='r' AND c.relpersistence='p' AND c.relowner=current_user::regrole AND c.relrowsecurity AND c.relforcerowsecurity
 AND NOT EXISTS((SELECT * FROM actual EXCEPT ALL SELECT * FROM expected) UNION ALL (SELECT * FROM expected EXCEPT ALL SELECT * FROM actual))
 AND NOT EXISTS((SELECT * FROM ac EXCEPT ALL SELECT * FROM ec) UNION ALL (SELECT * FROM ec EXCEPT ALL SELECT * FROM ac))
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid=c.oid AND (NOT convalidated OR NOT conenforced OR contype NOT IN('p','f','c','n')))
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_trigger WHERE tgrelid=c.oid AND NOT tgisinternal)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_rewrite WHERE ev_class=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute x CROSS JOIN LATERAL pg_catalog.aclexplode(x.attacl) a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND (SELECT count(*)=1 AND bool_and(polname='tenant' AND polcmd='*' AND polpermissive AND polroles=ARRAY[0::oid]
 AND pg_catalog.pg_get_expr(polqual,polrelid) COLLATE "C"=pg_catalog.pg_get_expr(polwithcheck,polrelid) COLLATE "C"
 AND regexp_replace(pg_catalog.pg_get_expr(polqual,polrelid),'[[:space:]()]','','g') COLLATE "C"=$2 COLLATE "C") FROM pg_catalog.pg_policy WHERE polrelid=c.oid)
 AND (SELECT count(*)=1 AND bool_and(k.conkey=ARRAY[1::smallint] AND NOT k.condeferrable
 AND i.indisvalid AND i.indisready AND i.indislive AND i.indisunique AND i.indisprimary AND i.indimmediate
 AND i.indnkeyatts=1 AND i.indnatts=1 AND i.indexprs IS NULL AND i.indpred IS NULL AND i.indoption[0]=0
 AND ic.relowner=c.relowner AND ic.relkind='i' AND ic.relpersistence='p' AND am.amname='btree'
 AND op.opcdefault AND op.opcintype='uuid'::regtype AND op.opcnamespace='pg_catalog'::regnamespace)
 FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_index i ON i.indexrelid=k.conindid
 JOIN pg_catalog.pg_class ic ON ic.oid=i.indexrelid JOIN pg_catalog.pg_am am ON am.oid=ic.relam
 JOIN pg_catalog.pg_opclass op ON op.oid=i.indclass[0] WHERE k.conrelid=c.oid AND k.contype='p')
 AND (SELECT count(*)=1 FROM pg_catalog.pg_index WHERE indrelid=c.oid)
 AND (SELECT count(*)=1 AND bool_and(confrelid='public.organizations'::regclass AND conkey=ARRAY[1::smallint]
 AND confkey=ARRAY[(SELECT attnum FROM pg_catalog.pg_attribute WHERE attrelid='public.organizations'::regclass AND attname='id')]
 AND NOT condeferrable AND confdeltype='c' AND confupdtype='a' AND confmatchtype='s') FROM pg_catalog.pg_constraint WHERE conrelid=c.oid AND contype='f')
 FROM pg_catalog.pg_class c WHERE c.oid=pg_catalog.to_regclass($1)`, "public."+item.target,
			`organization_id=NULLIFcurrent_setting'milvago.organization_id'::text,true,''::text::uuid`).Scan(&valid)
		if err != nil || !valid {
			return nil, errRecoveryJournalEvidence
		}
		if _, err := tx.Exec(ctx, `DROP TABLE pg_temp.milvago_recovery_seed_contract`); err != nil {
			return nil, err
		}
		allowed = append(allowed, oid)
	}
	return allowed, nil
}
