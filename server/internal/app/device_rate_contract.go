package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

func initializeDeviceRateReadiness(ctx context.Context, tx pgx.Tx, role string) error {
	var owner string
	if err := tx.QueryRow(ctx, `SELECT current_user`).Scan(&owner); err != nil {
		return err
	}
	var contracts []string
	for _, function := range []struct{ signature, ddl, delimiter, result, settings string }{
		{"public.consume_device_rate_budget(uuid,uuid,bytea,text)", deviceRateSQL, "$rate$", "smallint", "ARRAY['search_path=pg_catalog','plan_cache_mode=auto']::text[]"},
		{"public.consume_device_rate_batch(uuid,uuid[],bytea[],text[])", deviceRateBatchSQL, "$batch$", "smallint[]", "ARRAY['search_path=pg_catalog']::text[]"},
	} {
		ddl := strings.ReplaceAll(function.ddl, "\r\n", "\n")
		_, body, found := strings.Cut(ddl, "AS "+function.delimiter)
		body, _, ended := strings.Cut(body, function.delimiter+";")
		if !found || !ended {
			return errors.New("invalid embedded device admission contract")
		}
		digest := sha256.Sum256([]byte(body))
		contracts = append(contracts, `(p.oid=to_regprocedure(`+quoteLiteral(function.signature)+`)
 AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=`+quoteLiteral(hex.EncodeToString(digest[:]))+`
 AND p.prorettype=`+quoteLiteral(function.result)+`::regtype AND p.proconfig=`+function.settings+`)`)
	}
	definition := fmt.Sprintf(`CREATE OR REPLACE FUNCTION public.device_rate_ready(bigint) RETURNS boolean
 LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $ready$
 SELECT $1=%d AND count(*)=2 AND coalesce(bool_and(coalesce(
 (%s) AND p.proowner=%s::regrole AND p.prosecdef AND p.proisstrict AND NOT p.proretset
 AND p.prokind='f' AND p.provolatile='v' AND p.proparallel='u'
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.pronargdefaults=0 AND p.provariadic=0
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
  WHERE a.grantee=0 AND a.privilege_type='EXECUTE')
 AND has_function_privilege(current_user,p.oid,'EXECUTE'),false)),false)
 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname='public' AND p.proname IN ('consume_device_rate_budget','consume_device_rate_batch')
 $ready$;
 REVOKE ALL ON FUNCTION public.device_rate_ready(bigint) FROM PUBLIC;
 GRANT EXECUTE ON FUNCTION public.device_rate_ready(bigint) TO %s`, runtimeSchemaVersion, strings.Join(contracts, " OR "), quoteLiteral(owner), role)
	if _, err := tx.Exec(ctx, definition); err != nil {
		return err
	}
	var ready bool
	if err := tx.QueryRow(ctx, `SELECT public.device_rate_ready($1)`, runtimeSchemaVersion).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return errors.New("device admission storage does not match the runtime contract")
	}
	return nil
}
