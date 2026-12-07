package app

import (
	"context"
	_ "embed"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

// This immutable predecessor is admitted only while upgrading. Published
// callers always use the native guard; there is no runtime pg_locks fallback.
//
//go:embed identity_binding_context_legacy_v1.sql
var identityBindingContextLegacyV1SQL string

type identityBindingFunction struct {
	signature, result, volatility, tag string
	definer                            bool
	rows                               int
}

func identityBindingFunctions() []identityBindingFunction {
	return []identityBindingFunction{
		{"require_identity_binding_context(uuid)", "void", "s", "$context$", false, 0},
		{"record_identity_binding(uuid,uuid,uuid,integer)", "timestamptz", "v", "$record$", true, 0},
		{"close_identity_binding(uuid,uuid)", "boolean", "v", "$close$", true, 0},
		{"resolve_identity_binding(uuid,uuid,timestamptz)", "record", "v", "$resolve$", true, 1},
		{"resolve_identity_binding_batch(uuid,uuid,timestamptz[])", "record", "v", "$resolve_batch$", true, 100},
	}
}

func preflightIdentityBindingProtocol(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	var locked bool
	// Share the existing global migration fence, including its old restore path.
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(726403212)`).Scan(&locked); err != nil {
		return err
	}
	if !locked {
		return errors.New("identity binding protocol migration is already in progress")
	}
	if err := validatePostgresNativeSupport(ctx, tx, runtimeRole, projectorRole); err != nil {
		return err
	}
	var functions, batchFunctions int
	if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE p.proname='resolve_identity_binding_batch')
 FROM pg_catalog.pg_proc p WHERE p.pronamespace='public'::regnamespace
 AND p.proname IN('require_identity_binding_context','record_identity_binding','close_identity_binding','resolve_identity_binding','resolve_identity_binding_batch')`).Scan(&functions, &batchFunctions); err != nil {
		return err
	}
	if functions == 0 {
		return nil
	}
	if batchFunctions > 1 || functions-batchFunctions != 4 {
		return errors.New("identity binding protocol is partial or has unknown overloads")
	}
	return validateIdentityBindingProtocolContract(ctx, tx, runtimeRole, projectorRole, true, batchFunctions == 1)
}

func validateIdentityBindingProtocolContract(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string, allowLegacy, hasBatch bool) error {
	for _, function := range identityBindingFunctions() {
		if !hasBatch && function.tag == "$resolve_batch$" {
			continue
		}
		body, err := membershipRecoveryFunctionBody(identityBindingProtocolSQL, function.tag)
		if err != nil {
			return err
		}
		bodies := []string{strings.ReplaceAll(body, "\r\n", "\n")}
		if allowLegacy && function.tag == "$context$" {
			previous, err := membershipRecoveryFunctionBody(identityBindingContextLegacyV1SQL, function.tag)
			if err != nil {
				return err
			}
			bodies = append(bodies, strings.ReplaceAll(previous, "\r\n", "\n"))
		}
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=pg_catalog.to_regprocedure($7)
 AND p.proowner=current_user::regrole AND p.prosecdef=$4 AND p.proisstrict AND p.provolatile=$5::"char" AND p.proparallel='u'
 AND p.prokind='f' AND NOT p.proleakproof AND p.prosupport=0
 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.proretset=($6::integer>0) AND p.prorettype=pg_catalog.to_regtype($3)
 AND p.prorows=$6::integer AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
 AND (p.proname<>'resolve_identity_binding_batch' OR pg_catalog.pg_get_function_result(p.oid)=
  'TABLE(ordinality bigint, collaborator uuid, erased boolean, identity_allowed boolean)')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off'] AND cardinality(p.proconfig)=3
 AND pg_catalog.has_function_privilege($1,p.oid,'EXECUTE')=$4 AND NOT pg_catalog.has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner
 AND NOT($4 AND a.grantee=$1::regrole AND a.grantor=p.proowner AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid='pg_catalog.pg_proc'::regclass AND d.objid=p.oid AND d.deptype='e')
 AND replace(p.prosrc,E'\r\n',E'\n') COLLATE "C"=ANY($8::text[] COLLATE "C"))`, runtimeRole, projectorRole, function.result,
			function.definer, function.volatility, function.rows, "public."+function.signature, bodies).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errors.New("identity binding protocol has incompatible implementation, privileges or settings")
		}
	}
	return nil
}
