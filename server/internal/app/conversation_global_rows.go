package app

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
)

//go:embed conversation_global_rows.sql
var conversationGlobalRowsSQL string

// These helpers remain owner-only: a future API wrapper must verify current
// authorization, coverage and device scope before using their results.
func initializeConversationGlobalRowsCatalog(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid global conversation principals")
	}
	if err := initializeBoundedReadMigration(ctx, tx, conversationGlobalRowsSQL); err != nil {
		return err
	}
	signatures := []string{
		"validate_conversation_global_row_scope(uuid,uuid,text,text,text,text[])",
		"conversation_global_raw_rows(uuid,uuid,text,text,text,text[])",
		"conversation_global_canonical_rows(uuid,uuid,text,text,text,text[])",
		"conversation_global_raw_minimum(uuid,uuid,text,text,text,text,boolean)",
	}
	for _, signature := range signatures {
		for _, role := range []string{runtimeRole, projectorRole} {
			if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.`+signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
				return err
			}
		}
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT count(*)=4 AND bool_and((p.proowner=current_user::regrole AND NOT p.prosecdef AND p.proisstrict AND p.provolatile='s'
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto'] AND cardinality(p.proconfig)=2
 AND NOT has_function_privilege($2,p.oid,'EXECUTE') AND NOT has_function_privilege($3,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) IS TRUE)
 FROM unnest($1::text[]) s(signature) JOIN pg_proc p ON p.oid=to_regprocedure('public.'||s.signature)`, signatures, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("global conversation readers have incompatible ownership or privileges")
	}
	return nil
}

func initializeConversationGlobalRows(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	return withConversationGlobalCatalog(ctx, tx, func() error {
		return initializeConversationGlobalRowsCatalog(ctx, tx, runtimeRole, projectorRole)
	})
}
