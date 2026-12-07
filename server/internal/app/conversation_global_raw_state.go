package app

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
)

//go:embed conversation_global_raw_state.sql
var conversationGlobalRawStateSQL string

// The raw component alone cannot publish a complete model. Its owner must apply
// the returned canonical deltas before committing the enclosing publication.
func initializeConversationGlobalRawStateCatalog(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid global conversation principals")
	}
	if err := initializeConversationGlobalLocks(ctx, tx, runtimeRole, projectorRole); err != nil {
		return err
	}
	if err := initializeBoundedReadMigration(ctx, tx, conversationGlobalRawStateSQL); err != nil {
		return err
	}
	signatures := []string{"stage_conversation_global_raw_states_core(uuid,jsonb)", "stage_conversation_global_raw_states(uuid,jsonb)"}
	for _, signature := range signatures {
		for _, role := range []string{runtimeRole, projectorRole} {
			if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.`+signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
				return err
			}
		}
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT count(*)=2 AND bool_and((p.proowner=current_user::regrole AND NOT p.prosecdef AND p.proisstrict AND p.provolatile='v' AND p.proparallel='u'
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto'] AND cardinality(p.proconfig)=2
 AND NOT has_function_privilege($2,p.oid,'EXECUTE') AND NOT has_function_privilege($3,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) IS TRUE)
 FROM unnest($1::text[]) s(signature) JOIN pg_proc p ON p.oid=to_regprocedure('public.'||s.signature)`, signatures, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("global conversation raw state component has incompatible privileges")
	}
	return nil
}

func initializeConversationGlobalRawState(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	return withConversationGlobalCatalog(ctx, tx, func() error {
		return initializeConversationGlobalRawStateCatalog(ctx, tx, runtimeRole, projectorRole)
	})
}
