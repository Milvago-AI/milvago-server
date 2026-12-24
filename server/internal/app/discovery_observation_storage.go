package app

import (
	"context"
	_ "embed"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed discovery_observation_storage.sql
var discoveryObservationStorageSQL string

func initializeDiscoveryObservationStorage(ctx context.Context, tx pgx.Tx, runtimeRole string) error {
	if tx == nil || runtimeRole == "" {
		return errDiscoveryObservation
	}
	var safe bool
	if err := tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM pg_class c
 WHERE c.oid IN(to_regclass('public.discovery_observation_receipts'),to_regclass('public.discovery_observations'))
 AND (c.relowner<>current_user::regrole OR c.relkind<>'p' OR c.relpersistence<>'p'))`).Scan(&safe); err != nil {
		return err
	} else if !safe {
		return errors.New("discovery observation storage has incompatible ownership")
	}
	if err := initializeBoundedReadMigration(ctx, tx, discoveryObservationStorageSQL); err != nil {
		return err
	}
	role := pgx.Identifier{runtimeRole}.Sanitize()
	if _, err := tx.Exec(ctx, `REVOKE ALL ON public.discovery_observation_receipts,public.discovery_observations,public.discovery_observation_coverage FROM `+role+`;
 GRANT EXECUTE ON FUNCTION public.record_discovery_observation(uuid,uuid,uuid,text,bigint,integer,integer,timestamptz,bytea,jsonb,text,timestamptz),public.purge_discovery_observations(uuid,timestamptz,timestamptz,boolean),public.erase_discovery_subject_observations(uuid,uuid,integer),public.discovery_subject_observations_pending(uuid,uuid),public.discovery_observation_storage_ready() TO `+role); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.discovery_vault_pending(uuid),public.discovery_observations_covered_from(uuid) TO `+role); err != nil {
		return err
	}
	if err := validateConversationGlobalRelation(ctx, tx, conversationGlobalRelation{name: "discovery_observation_coverage", columns: []string{"organization_id", "covered_from"}, keys: []string{"organization_id"}, checks: []string{"isfinite(covered_from)"}, foreign: []conversationGlobalForeignKey{{"organizations", []string{"organization_id"}, []string{"id"}}}}, []string{runtimeRole}); err != nil {
		return err
	}
	for _, spec := range []struct {
		name, partition string
		keys            []string
	}{
		{"discovery_observation_receipts", "HASH (organization_id, device_id)", []string{"organization_id", "device_id", "scope", "sequence", "page"}},
		{"discovery_observations", "RANGE (occurred_at)", []string{"organization_id", "device_id", "id", "occurred_at"}},
	} {
		if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='p' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_partkeydef(c.oid)=$2
 AND (SELECT count(*)=1 AND bool_and(polname='tenant' AND polcmd='*') FROM pg_policy WHERE polrelid=c.oid)
 AND EXISTS(SELECT 1 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid
 WHERE k.conrelid=c.oid AND k.contype='p' AND k.convalidated AND NOT k.condeferrable
 AND i.indisvalid AND i.indisready AND i.indisunique AND i.indisprimary
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY x(n,p)
 JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=x.n ORDER BY x.p)=$3::text[])
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND NOT has_any_column_privilege($4,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
 FROM pg_class c WHERE c.oid=to_regclass($1)`, "public."+spec.name, spec.partition, spec.keys, runtimeRole).Scan(&safe); err != nil {
			return err
		} else if !safe {
			return errors.New("discovery observation storage contract is incompatible")
		}
		if err := validateDiscoveryObservationRelation(ctx, tx, spec.name); err != nil {
			return err
		}
	}
	for _, item := range []struct {
		table string
		index conversationGlobalIndex
	}{
		{"discovery_observation_receipts", conversationGlobalIndex{"discovery_observation_receipts_expiry", []string{"organization_id", "expires_at", "device_id", "scope", "sequence", "page"}, nil, ""}},
		{"discovery_observations", conversationGlobalIndex{"discovery_observations_time", []string{"organization_id", "occurred_at", "id", "device_id"}, nil, ""}},
		{"discovery_observations", conversationGlobalIndex{"discovery_observations_receipt", []string{"organization_id", "device_id", "scope", "sequence", "page", "occurred_at"}, nil, ""}},
		{"discovery_observations", conversationGlobalIndex{"discovery_observations_private_expiry", []string{"organization_id", "private_until", "occurred_at", "id", "device_id"}, nil, "private_ciphertext<>''"}},
		{"discovery_observations", conversationGlobalIndex{"discovery_observations_subject", []string{"organization_id", "subject_id", "occurred_at", "id", "device_id"}, nil, "subject_id IS NOT NULL"}},
	} {
		if err := validateConversationGlobalIndexContract(ctx, tx, item.table, item.index); err != nil {
			return err
		}
	}
	// Leaves are never public entry points, including through column grants.
	rows, err := tx.Query(ctx, `SELECT c.oid::regclass::text FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
 WHERE i.inhparent IN('public.discovery_observations'::regclass,'public.discovery_observation_receipts'::regclass)`)
	if err != nil {
		return err
	}
	leaves, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, leaf := range leaves {
		if err = tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND c.relnamespace='milvago_storage'::regnamespace
 AND NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=c.oid)
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND NOT has_table_privilege($2,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
 AND NOT has_any_column_privilege($2,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
 FROM pg_class c WHERE c.oid=to_regclass($1)`, leaf, runtimeRole).Scan(&safe); err != nil {
			return err
		}
		if !safe {
			return errors.New("discovery observation leaf has incompatible authority")
		}
	}
	for _, entry := range []struct {
		signature, result, language, volatility string
		definer, strict, publicEntry            bool
		settings                                []string
	}{
		{"record_discovery_observation(uuid,uuid,uuid,text,bigint,integer,integer,timestamptz,bytea,jsonb,text,timestamptz)", "boolean", "plpgsql", "v", true, true, true, []string{"search_path=pg_catalog, pg_temp", "plan_cache_mode=force_custom_plan", "jit=off", "TimeZone=utc"}},
		{"purge_discovery_observations(uuid,timestamptz,timestamptz,boolean)", "bigint", "plpgsql", "v", true, true, true, []string{"search_path=pg_catalog, pg_temp", "plan_cache_mode=force_custom_plan", "jit=off", "TimeZone=utc"}},
		{"erase_discovery_subject_observations(uuid,uuid,integer)", "bigint", "plpgsql", "v", true, true, true, []string{"search_path=pg_catalog, pg_temp", "plan_cache_mode=force_custom_plan", "jit=off"}},
		{"discovery_subject_observations_pending(uuid,uuid)", "boolean", "plpgsql", "s", true, true, true, []string{"search_path=pg_catalog, pg_temp", "plan_cache_mode=force_custom_plan", "jit=off"}},
		{"discovery_vault_pending(uuid)", "boolean", "plpgsql", "s", true, true, true, []string{"search_path=pg_catalog, pg_temp", "plan_cache_mode=force_custom_plan", "jit=off"}},
		{"discovery_observations_covered_from(uuid)", "timestamptz", "plpgsql", "s", true, true, true, []string{"search_path=pg_catalog, pg_temp", "plan_cache_mode=force_custom_plan", "jit=off"}},
		{"start_discovery_observation_coverage()", "trigger", "plpgsql", "v", true, false, false, []string{"search_path=pg_catalog, pg_temp", "plan_cache_mode=force_custom_plan", "jit=off"}},
		{"discovery_observation_storage_ready()", "boolean", "sql", "s", true, false, true, []string{"search_path=pg_catalog, pg_temp"}},
		{"require_discovery_observation()", "trigger", "plpgsql", "v", true, false, false, []string{"search_path=pg_catalog, pg_temp", "plan_cache_mode=force_custom_plan", "jit=off"}},
		{"reject_discovery_observation_overflow()", "trigger", "plpgsql", "v", false, false, false, []string{"search_path=pg_catalog, pg_temp"}},
	} {
		if err = tx.QueryRow(ctx, `SELECT p.proowner=current_user::regrole AND p.prorettype=to_regtype($2)
 AND l.lanname=$3 AND p.provolatile::text=$4 AND p.prosecdef=$5 AND p.proisstrict=$6
 AND p.proparallel='u' AND p.prokind='f' AND NOT p.proretset AND p.pronargdefaults=0
 AND p.proconfig @> $7::text[] AND p.proconfig <@ $7::text[]
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
 WHERE a.grantee<>p.proowner AND (NOT $8::boolean OR a.grantee<>$9::regrole OR a.privilege_type<>'EXECUTE' OR a.is_grantable))
 AND has_function_privilege($9,p.oid,'EXECUTE')=$8
 FROM pg_proc p JOIN pg_language l ON l.oid=p.prolang WHERE p.oid=to_regprocedure($1)`, "public."+entry.signature, entry.result, entry.language, entry.volatility, entry.definer, entry.strict, entry.settings, entry.publicEntry, runtimeRole).Scan(&safe); err != nil {
			return err
		}
		if !safe {
			return errors.New("discovery observation function has incompatible authority")
		}
	}
	return nil
}

// Compare the installed columns and constraints with PostgreSQL's own parsed
// representation of the embedded DDL, instead of trusting IF NOT EXISTS.
func validateDiscoveryObservationRelation(ctx context.Context, tx pgx.Tx, name string) error {
	prefix := "CREATE TABLE IF NOT EXISTS public." + name + " ("
	_, tail, found := strings.Cut(strings.ReplaceAll(discoveryObservationStorageSQL, "\r\n", "\n"), prefix)
	body, _, complete := strings.Cut(tail, ") PARTITION BY")
	if !found || !complete {
		return errors.New("invalid discovery observation contract")
	}
	// PostgreSQL forbids foreign keys from temporary to permanent relations.
	// Compare those separately against the actual referenced relation below.
	body, _, foreignFound := strings.Cut(body, ",\n FOREIGN KEY")
	if !foreignFound {
		return errors.New("missing discovery observation foreign key contract")
	}
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE milvago_observation_contract (`+body+`) ON COMMIT DROP`); err != nil {
		return err
	}
	var valid bool
	err := tx.QueryRow(ctx, `WITH actual AS(
 SELECT attname,atttypid,atttypmod,attnotnull,attcollation,attgenerated,attidentity FROM pg_attribute
 WHERE attrelid=to_regclass($1) AND attnum>0 AND NOT attisdropped), expected AS(
 SELECT attname,atttypid,atttypmod,attnotnull,attcollation,attgenerated,attidentity FROM pg_attribute
 WHERE attrelid='pg_temp.milvago_observation_contract'::regclass AND attnum>0 AND NOT attisdropped),
 ac AS(SELECT contype,conkey,confrelid,confkey,confupdtype,confdeltype,confmatchtype,condeferrable,condeferred,pg_get_expr(conbin,conrelid) AS expr
 FROM pg_constraint WHERE conrelid=to_regclass($1) AND conparentid=0 AND convalidated AND contype<>'f'),
 ec AS(SELECT contype,conkey,confrelid,confkey,confupdtype,confdeltype,confmatchtype,condeferrable,condeferred,pg_get_expr(conbin,conrelid) AS expr
 FROM pg_constraint WHERE conrelid='pg_temp.milvago_observation_contract'::regclass AND conparentid=0)
 SELECT NOT EXISTS((SELECT * FROM actual EXCEPT ALL SELECT * FROM expected) UNION ALL (SELECT * FROM expected EXCEPT ALL SELECT * FROM actual))
 AND NOT EXISTS((SELECT * FROM ac EXCEPT ALL SELECT * FROM ec) UNION ALL (SELECT * FROM ec EXCEPT ALL SELECT * FROM ac))
 AND NOT EXISTS(SELECT 1 FROM pg_attrdef WHERE adrelid=to_regclass($1))
 AND NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid=to_regclass($1) AND NOT convalidated)`, "public."+name).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("discovery observation columns or constraints are incompatible")
	}
	if _, err = tx.Exec(ctx, `DROP TABLE pg_temp.milvago_observation_contract`); err != nil {
		return err
	}
	parent := "devices"
	columns, target := []string{"organization_id", "device_id"}, []string{"organization_id", "id"}
	if name == "discovery_observations" {
		parent = "discovery_observation_receipts"
		columns = []string{"organization_id", "device_id", "scope", "sequence", "page"}
		target = columns
	}
	if err = tx.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(k.confrelid=to_regclass($2) AND k.convalidated
 AND NOT k.condeferrable AND k.confdeltype='c' AND k.confupdtype='a' AND k.confmatchtype='s'
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY x(n,p) JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=x.n ORDER BY x.p)=$3::text[]
 AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY x(n,p) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=x.n ORDER BY x.p)=$4::text[])
 FROM pg_constraint k WHERE k.conrelid=to_regclass($1) AND k.contype='f' AND k.conparentid=0 AND k.confrelid=to_regclass($2)`, "public."+name, "public."+parent, columns, target).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("discovery observation erasure dependency is incompatible")
	}
	count := 1
	if name == "discovery_observations" {
		count = 2
		if err = tx.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(k.convalidated AND NOT k.condeferrable
 AND k.confdeltype='r' AND k.confupdtype='a' AND k.confmatchtype='s'
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY x(n,p) JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=x.n ORDER BY x.p)=ARRAY['organization_id','subject_id']
 AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY x(n,p) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=x.n ORDER BY x.p)=ARRAY['organization_id','id'])
 FROM pg_constraint k WHERE k.conrelid='public.discovery_observations'::regclass AND k.contype='f' AND k.conparentid=0 AND k.confrelid='public.collaborators'::regclass`).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errors.New("discovery observation subject dependency is incompatible")
		}
	}
	if err = tx.QueryRow(ctx, `SELECT count(*)=$2 FROM pg_constraint WHERE conrelid=to_regclass($1) AND contype='f' AND conparentid=0`, "public."+name, count).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("discovery observation has an unexpected dependency")
	}
	return nil
}

func (a *App) captureDiscoveryObservation(ctx context.Context, tx pgx.Tx, org, device string, raw []byte, at int64) error {
	privacy, err := a.readIngestPrivacy(ctx, tx, org)
	if err != nil {
		return err
	}
	var days int
	if err = tx.QueryRow(ctx, `SELECT retention_days FROM public.settings WHERE organization_id=$1 FOR SHARE`, org).Scan(&days); err != nil {
		return err
	}
	if days < 1 || days > maxDataRetentionDays || privacy.Config.IdentityDays < 7 || privacy.Config.IdentityDays > maxDataRetentionDays {
		return errDiscoveryObservation
	}
	until := time.Unix(at, 0).UTC().AddDate(0, 0, min(days, privacy.Config.IdentityDays))
	_, err = a.recordDiscoveryObservation(ctx, tx, org, device, raw, until)
	return err
}

func (a *App) purgeDiscoveryObservationBatches(ctx context.Context, org string) error {
	for _, private := range []bool{true, false} {
		for {
			count, err := a.purgeDiscoveryObservationBatch(ctx, org, private)
			if err != nil {
				return err
			}
			if count < factPurgeBatchSize {
				break
			}
		}
	}
	return nil
}

func (a *App) purgeDiscoveryObservationBatch(ctx context.Context, org string, private bool) (int64, error) {
	tx, err := tenantTx(ctx, a.db, org)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return 0, err
	}
	if err = sharedBarrier(ctx, tx, org, true); err != nil {
		return 0, err
	}
	var now time.Time
	var days int
	if err = tx.QueryRow(ctx, `SELECT statement_timestamp(),retention_days FROM public.settings WHERE organization_id=$1 FOR SHARE`, org).Scan(&now, &days); err != nil {
		return 0, err
	}
	privacy, err := a.readPrivacy(ctx, tx, org)
	if err != nil {
		return 0, err
	}
	var count int64
	if err = tx.QueryRow(ctx, `SELECT public.purge_discovery_observations($1,$2,$3,$4)`, org, now.UTC().AddDate(0, 0, -days), now.UTC().AddDate(0, 0, -privacy.Config.IdentityDays), private).Scan(&count); err != nil {
		return 0, err
	}
	if count > 0 {
		family := "discovery_observations"
		if private {
			family = "discovery_observation_private"
		}
		if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details) VALUES($1,'system','retention.purge','organization',jsonb_build_object($2::text,$3::bigint))`, org, family, count); err != nil {
			return 0, err
		}
	}
	return count, tx.Commit(ctx)
}

func prepareDiscoveryObservationDays(ctx context.Context, pool *pgxpool.Pool) error {
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	return prepareDiscoveryObservationDaysAt(ctx, pool, now)
}

func prepareDiscoveryObservationDaysAt(ctx context.Context, pool *pgxpool.Pool, now time.Time) error {
	for day := -3; day <= 7; day++ {
		tx, err := temporalTx(ctx, pool)
		if err != nil {
			return err
		}
		err = createStorageDay(ctx, tx, "public.discovery_observations", "occurred_at", now.UTC().AddDate(0, 0, day))
		if err == nil {
			err = tx.Commit(ctx)
		}
		rollbackReadmodelWork(tx)
		if err != nil {
			return err
		}
	}
	return nil
}

// The caller keeps native validation, current authority and the final commit
// in the ingestion transaction. This function alone does not acknowledge a page.
func (a *App) recordDiscoveryObservation(ctx context.Context, tx pgx.Tx, org, device string, raw []byte, privateUntil time.Time) (bool, error) {
	if tx == nil || a == nil {
		return false, errDiscoveryObservation
	}
	writer := a
	if len(a.config.vaultRoot) != 0 {
		vault, err := a.tenantVault(ctx, tx, org)
		if err != nil {
			return false, err
		}
		writer = &App{config: Config{vault: vault}}
	}
	value, err := writer.sealDiscoveryObservation(org, device, raw, privateUntil)
	if err != nil {
		return false, err
	}
	var inserted bool
	err = tx.QueryRow(ctx, `SELECT public.record_discovery_observation($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		org, device, value.id, value.scope, value.sequence, value.page, value.pages, value.occurredAt,
		value.fingerprint[:], value.metadata, value.privateCiphertext, value.privateUntil).Scan(&inserted)
	return inserted, err
}
