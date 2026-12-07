package app

import (
	"context"
	_ "embed"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

//go:embed conversation_route_reads.sql
var conversationRouteReadsSQL string

func initializeConversationRouteReads(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if err := initializeBoundedReadMigration(ctx, tx, conversationRouteReadsSQL); err != nil {
		return err
	}
	const signature = "public.read_conversation_route_groups(uuid,timestamptz,timestamptz,text,boolean)"
	if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION `+signature+` FROM `+pgx.Identifier{projectorRole}.Sanitize()+`;
 GRANT EXECUTE ON FUNCTION `+signature+` TO `+pgx.Identifier{runtimeRole}.Sanitize()); err != nil {
		return err
	}
	parts := strings.Split(conversationRouteReadsSQL, "$route_groups$")
	if len(parts) != 3 {
		return errors.New("invalid compiled conversation routing reader")
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT (p.proowner=current_user::regrole AND p.prosecdef AND p.proisstrict AND p.provolatile='s' AND p.proparallel='u'
 AND p.prokind='f' AND p.proretset AND p.prorettype='record'::regtype AND NOT p.proleakproof
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND p.prosrc COLLATE "C"=$3 COLLATE "C"
 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off']
 AND has_function_privilege($1,p.oid,'EXECUTE') AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
 WHERE a.grantee<>p.proowner AND NOT(a.grantee=$1::regrole AND a.privilege_type='EXECUTE'))) IS TRUE
 FROM pg_proc p WHERE p.oid='public.read_conversation_route_groups(uuid,timestamptz,timestamptz,text,boolean)'::regprocedure`, runtimeRole, projectorRole, parts[1]).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("conversation routing reader has incompatible ownership, code or privileges")
	}
	return nil
}
