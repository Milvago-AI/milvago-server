package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Source entries have fixed names and trusted, source-specific bodies. The
// runtime can learn readiness without gaining access to any private relation.
type historicalSourceEntry struct {
	name  string
	lock  string
	body  func() (string, error)
	check func(context.Context, pgx.Tx, string) error
}

func (entry historicalSourceEntry) qualified() string {
	return pgx.Identifier{"public", entry.name}.Sanitize()
}

func (entry historicalSourceEntry) validate(ctx context.Context, tx pgx.Tx, role string) error {
	body, err := entry.body()
	if err != nil || role == "" || len(role) > 63 {
		return errHistoricalArtifactEvidence
	}
	digest := sha256.Sum256([]byte(strings.ReplaceAll(body, "\r\n", "\n")))
	var valid bool
	err = tx.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(
 p.oid=to_regprocedure($4)
 AND p.proowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND p.prosecdef AND p.prokind='f' AND p.prorettype='boolean'::regtype AND NOT p.proretset
 AND NOT p.proisstrict AND NOT p.proleakproof AND p.provolatile='v' AND p.proparallel='u'
 AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND cardinality(p.proconfig)=3 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','TimeZone=UTC']
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$2
 AND has_function_privilege($1,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
 WHERE a.grantee<>p.proowner AND NOT(a.grantee=$1::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)))
 FROM pg_proc p WHERE p.pronamespace='public'::regnamespace AND p.proname=$3::name`, role, hex.EncodeToString(digest[:]), entry.name, entry.qualified()+"()").Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func (entry historicalSourceEntry) require(ctx context.Context, tx pgx.Tx, role string) error {
	if err := entry.validate(ctx, tx, role); err != nil {
		return err
	}
	var ready bool
	if err := tx.QueryRow(ctx, `SELECT `+entry.qualified()+`()`).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return errHistoricalArtifactEvidence
	}
	return nil
}

// Explicit migration stage only. Existing definitions must validate: restarting
// an installer must not silently repair a weakened definer or grant authority.
func (entry historicalSourceEntry) initialize(ctx context.Context, pool *pgxpool.Pool, role string) error {
	if pool == nil {
		return errHistoricalArtifactEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := beginDatabaseTx(ctx, pool)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return err
	}
	if err = historicalJobRuntimePrincipal(ctx, tx, role); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, entry.lock); err != nil {
		return err
	}
	var installed string
	if err = tx.QueryRow(ctx, `SELECT api_role FROM public.historical_budget WHERE singleton`).Scan(&installed); err != nil || installed != role {
		return errHistoricalArtifactEvidence
	}
	if err = entry.check(ctx, tx, role); err != nil {
		return err
	}
	var count int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM pg_proc WHERE pronamespace='public'::regnamespace AND proname=$1::name`, entry.name).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		body, err := entry.body()
		if err != nil {
			return err
		}
		const delimiter = "$historicalready$"
		if strings.Contains(body, delimiter) {
			return errHistoricalArtifactEvidence
		}
		definition := entry.qualified() + "()"
		if _, err = tx.Exec(ctx, `CREATE FUNCTION `+definition+` RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER PARALLEL UNSAFE
 SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET TimeZone='UTC'
 AS `+delimiter+body+delimiter+`;
 REVOKE ALL ON FUNCTION `+definition+` FROM PUBLIC;
 GRANT EXECUTE ON FUNCTION `+definition+` TO `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	if err = entry.require(ctx, tx, role); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
