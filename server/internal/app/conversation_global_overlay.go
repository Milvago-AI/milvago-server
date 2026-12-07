package app

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
)

//go:embed conversation_global_overlay.sql
var conversationGlobalOverlaySQL string

//go:embed conversation_global_members.sql
var conversationGlobalMembersSQL string

//go:embed conversation_global_bulk.sql
var conversationGlobalBulkSQL string

func initializeConversationGlobalRawOverlay(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	return withConversationGlobalCatalog(ctx, tx, func() error {
		if err := initializeConversationGlobalDirtyDays(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
		if err := initializeConversationGlobalRowsCatalog(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
		if err := initializeBoundedReadMigration(ctx, tx, conversationGlobalOverlaySQL); err != nil {
			return err
		}
		if err := initializeBoundedReadMigration(ctx, tx, conversationGlobalMembersSQL); err != nil {
			return err
		}
		if err := initializeBoundedReadMigration(ctx, tx, conversationGlobalBulkSQL); err != nil {
			return err
		}
		for _, function := range []struct {
			signature string
			rows      int
			void      bool
		}{
			{"public.conversation_global_hour_headers(uuid,uuid,text,text,text,timestamptz[])", 1000, false},
			{"public.conversation_global_raw_overlay(uuid,uuid,text,text,text)", 256, false},
			{"public.conversation_global_overlay_frame(uuid,uuid,text,text,text)", 1, false},
			{"public.conversation_global_overlay_neighbors(uuid,uuid,text,text,text,jsonb)", 256, false},
			{"public.conversation_global_frame_neighbors(uuid,uuid,text,text,text,jsonb,jsonb)", 256, false},
			{"public.validate_conversation_global_neighbor_requests(uuid,uuid,text,text,text,jsonb)", 0, true},
			{"public.conversation_global_overlay_keys(uuid,uuid,text,text,text,text[])", 256, false},
			{"public.conversation_global_frame_keys(uuid,uuid,text,text,text,text[],jsonb)", 256, false},
			{"public.conversation_global_frame_raw_members(uuid,uuid,text,text,text,text[],jsonb)", 4096, false},
			{"public.conversation_global_frame_map(uuid,uuid,text,text,text,text[],integer,jsonb,jsonb)", 4096, false},
			{"public.conversation_global_overlay_map(uuid,uuid,text,text,text,text[],integer)", 4096, false},
			{"public.conversation_global_bulk_map(uuid,uuid[],text[],text[],text[],jsonb,integer)", 4096, false},
		} {
			for _, role := range []string{runtimeRole, projectorRole} {
				if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION `+function.signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
					return err
				}
			}
			var valid bool
			if err := tx.QueryRow(ctx, `SELECT (p.proowner=current_user::regrole AND NOT p.prosecdef AND p.proisstrict AND p.provolatile='s' AND p.proparallel='u'
 AND p.proretset=(NOT $5::boolean) AND p.prorettype=CASE WHEN $5::boolean THEN 'void'::regtype ELSE 'record'::regtype END
 AND p.prorows=$4 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off'] AND cardinality(p.proconfig)=3
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) IS TRUE
 FROM pg_proc p WHERE p.oid=to_regprocedure($3)`, runtimeRole, projectorRole, function.signature, function.rows, function.void).Scan(&valid); err != nil {
				return err
			}
			if !valid {
				return errors.New("global conversation raw overlay has incompatible ownership or privileges")
			}
		}
		return nil
	})
}
