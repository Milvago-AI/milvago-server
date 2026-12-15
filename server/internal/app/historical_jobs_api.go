package app

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed historical_jobs_api.sql
var historicalJobsAPISQL string

var historicalJobEntries = []struct {
	signature, tag, result string
	runtime, mutation      bool
}{
	{"historical_job_actor(uuid,bytea,text,boolean,boolean)", "actor", "uuid", false, false},
	{"prepare_historical_job(uuid,uuid,text,text,timestamptz,bytea,bigint,text,timestamptz,timestamptz,boolean,boolean,bytea)", "prepare", "void", true, true},
	{"historical_job_status(uuid,uuid,bytea)", "status", "jsonb", true, false},
	{"historical_job_page(uuid,uuid,bytea,integer,text)", "page", "bytea", true, false},
	{"cancel_historical_job(uuid,uuid,bytea)", "cancel", "void", true, true},
	{"invalidate_historical_jobs_for_erasure(uuid)", "invalidate", "void", false, true},
}

func historicalJobRuntimePrincipal(ctx context.Context, tx pgx.Tx, role string) error {
	var safe bool
	if role == "" || len(role) > 63 {
		return errHistoricalArtifactEvidence
	}
	if err := tx.QueryRow(ctx, `SELECT r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
 AND r.oid<>current_user::regrole AND NOT pg_has_role(r.oid,current_user::regrole,'MEMBER')
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members WHERE member=r.oid)
 AND NOT has_schema_privilege(r.oid,'public','CREATE') AND NOT has_database_privilege(r.oid,current_database(),'CREATE')
 FROM pg_roles r WHERE r.rolname=$1`, role).Scan(&safe); err != nil || !safe {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func validateHistoricalJobAPI(ctx context.Context, tx pgx.Tx) error {
	var role string
	if err := tx.QueryRow(ctx, `SELECT api_role FROM public.historical_budget WHERE singleton`).Scan(&role); err != nil {
		return errHistoricalArtifactEvidence
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_proc p WHERE p.pronamespace='public'::regnamespace
 AND p.proname IN('historical_job_actor','prepare_historical_job','historical_job_status','historical_job_page','cancel_historical_job','invalidate_historical_jobs_for_erasure')`).Scan(&count); err != nil {
		return err
	}
	if role == "" {
		if count != 0 {
			return errHistoricalArtifactEvidence
		}
		return nil
	}
	if count != len(historicalJobEntries) {
		return errHistoricalArtifactEvidence
	}
	if err := historicalJobRuntimePrincipal(ctx, tx, role); err != nil {
		return err
	}
	return validateHistoricalJobEntries(ctx, tx, role)
}

// Catalog-only checks also run under the serving principal before invoking a
// definer entry. They need no raw access to the private job or budget tables.
func validateHistoricalJobEntries(ctx context.Context, tx pgx.Tx, role string) error {
	return validateHistoricalJobTemplate(ctx, tx, role, historicalJobsAPISQL)
}

// Only run under the schema owner's bootstrap transaction and advisory lock.
func upgradeHistoricalJobAccess(ctx context.Context, tx pgx.Tx) error {
	if validateHistoricalJobAPI(ctx, tx) == nil {
		return nil
	}
	var role string
	if err := tx.QueryRow(ctx, "SELECT api_role FROM public.historical_budget WHERE singleton FOR UPDATE").Scan(&role); err != nil {
		return err
	}
	if err := historicalJobRuntimePrincipal(ctx, tx, role); err != nil {
		return err
	}
	if err := validateHistoricalJobTemplate(ctx, tx, role, legacyAccessSQL(historicalJobsAPISQL)); err != nil {
		return err
	}
	start := strings.Index(historicalJobsAPISQL, "CREATE FUNCTION public.historical_job_actor(")
	end := strings.Index(historicalJobsAPISQL, "END $actor$;")
	if start < 0 || end < start {
		return errHistoricalArtifactEvidence
	}
	definition := historicalJobsAPISQL[start : end+len("END $actor$;")]
	_, err := tx.Exec(ctx, strings.Replace(definition, "CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1))
	return err
}

func validateHistoricalJobTemplate(ctx context.Context, tx pgx.Tx, role, template string) error {
	if role == "" || len(role) > 63 {
		return errHistoricalArtifactEvidence
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_proc p WHERE p.pronamespace='public'::regnamespace
 AND p.proname IN('historical_job_actor','prepare_historical_job','historical_job_status','historical_job_page','cancel_historical_job','invalidate_historical_jobs_for_erasure')`).Scan(&count); err != nil {
		return err
	}
	if count != len(historicalJobEntries) {
		return errHistoricalArtifactEvidence
	}
	for _, entry := range historicalJobEntries {
		marker := "$" + entry.tag + "$"
		parts := strings.Split(template, marker)
		if len(parts) != 3 {
			return errHistoricalArtifactEvidence
		}
		digest := sha256.Sum256([]byte(strings.ReplaceAll(parts[1], "\r\n", "\n")))
		volatility := "s"
		if entry.mutation {
			volatility = "v"
		}
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT p.proowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass) AND p.prosecdef AND p.proisstrict AND NOT p.proretset AND NOT p.proleakproof
 AND p.prokind='f' AND p.provolatile=$2::"char" AND p.proparallel='u' AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prorettype=to_regtype($3) AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','TimeZone=UTC'] AND cardinality(p.proconfig)=2
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$4
 AND has_function_privilege($5,p.oid,'EXECUTE')=$6
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner
 AND NOT($6 AND a.grantee=$5::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 FROM pg_proc p WHERE p.oid=to_regprocedure($1)`, "public."+entry.signature, volatility, entry.result, hex.EncodeToString(digest[:]), role, entry.runtime).Scan(&valid); err != nil || !valid {
			return errHistoricalArtifactEvidence
		}
	}
	return nil
}

// Explicit private activation: API pools get four narrow entries, never the
// storage-owner credential or raw grants. Normal migration/serving stays closed
// until the complete current-policy controller is installed.
func initializeHistoricalJobAPI(ctx context.Context, pool *pgxpool.Pool, runtimeRole string) error {
	store, err := openHistoricalJobStorage(ctx, pool, nil)
	if err != nil {
		return err
	}
	tx, err := store.begin(ctx, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	if err = historicalJobRuntimePrincipal(ctx, tx, runtimeRole); err != nil {
		return err
	}
	var installed string
	if err = tx.QueryRow(ctx, `SELECT api_role FROM public.historical_budget WHERE singleton FOR UPDATE`).Scan(&installed); err != nil {
		return err
	}
	if installed != "" && installed != runtimeRole {
		return errHistoricalArtifactEvidence
	}
	if installed == "" {
		if _, err = tx.Exec(ctx, historicalJobsAPISQL); err != nil {
			return err
		}
		role := pgx.Identifier{runtimeRole}.Sanitize()
		for _, entry := range historicalJobEntries {
			if entry.runtime {
				if _, err = tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.`+entry.signature+` TO `+role); err != nil {
					return err
				}
			}
		}
		if _, err = tx.Exec(ctx, `UPDATE public.historical_budget SET api_role=$1 WHERE singleton`, runtimeRole); err != nil {
			return err
		}
	}
	if err = validateHistoricalJobAPI(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
