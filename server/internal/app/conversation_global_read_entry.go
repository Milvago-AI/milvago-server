package app

import (
	"context"
	_ "embed"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

//go:embed conversation_global_read_entry.sql
var conversationGlobalReadEntrySQL string

// Bootstrap adopts this explicitly only after global storage, erasure and
// maintenance share the protocol. Installing it does not change legacy routes.
func initializeConversationGlobalReadEntry(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	return withConversationGlobalCatalog(ctx, tx, func() error {
		if err := initializeConversationGlobalEligibleOverlay(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
		sql, err := conversationGlobalEligibleOverlaySQL()
		if err != nil {
			return err
		}
		const marker = "CREATE OR REPLACE FUNCTION public.conversation_global_eligible_bulk_map("
		if strings.Count(sql, marker) != 1 {
			return errors.New("global conversation read entry template changed")
		}
		sql = sql[strings.Index(sql, marker):]
		if next := strings.Index(sql[1:], "\nCREATE OR REPLACE FUNCTION "); next >= 0 {
			sql = sql[:next+1]
		}
		const fence = " IF key_count=0 THEN RETURN; END IF;"
		if strings.Count(sql, fence) != 1 {
			return errors.New("global conversation read validation fence changed")
		}
		sql = strings.Replace(sql, fence, fence+"\n PERFORM public.require_conversation_global_read_coverage(tenant);", 1)
		sql = strings.ReplaceAll(sql, "public.conversation_global_eligible_bulk_map(", "public.conversation_global_api_bulk_map(")
		if err = initializeBoundedReadMigration(ctx, tx, conversationGlobalReadEntrySQL+"\n"+sql); err != nil {
			return err
		}
		for _, function := range []struct {
			signature, result string
			rows              int
			public            bool
		}{
			{"require_conversation_global_read_coverage(uuid)", "void", 0, false},
			{"conversation_global_api_bulk_map(uuid,uuid[],text[],text[],text[],jsonb,integer)", "record", 4096, false},
			{"read_conversation_global_bulk(uuid,uuid[],text[],text[],text[],jsonb,integer)", "record", 4096, true},
			{"conversation_global_correlation_bulk_map(uuid,uuid[],text[],text[],text[],text[])", "record", 256, false},
			{"read_conversation_global_correlations_bulk(uuid,uuid[],text[],text[],text[],text[])", "record", 256, true},
		} {
			for _, role := range []string{runtimeRole, projectorRole} {
				if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.`+function.signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
					return err
				}
			}
			if function.public {
				if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.`+function.signature+` TO `+pgx.Identifier{runtimeRole}.Sanitize()); err != nil {
					return err
				}
			}
			var valid bool
			if err := tx.QueryRow(ctx, `SELECT p.proowner=current_user::regrole AND p.prosecdef=$4 AND p.proisstrict AND p.provolatile='s' AND p.proparallel='u'
 AND p.proretset=($2::integer>0) AND p.prorows=$2 AND p.prorettype=to_regtype($3)
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off'] AND cardinality(p.proconfig)=3
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
 WHERE a.grantee<>p.proowner AND NOT($4 AND a.grantee=$5::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 FROM pg_proc p WHERE p.oid=to_regprocedure($1)`, "public."+function.signature, function.rows, function.result, function.public, runtimeRole).Scan(&valid); err != nil {
				return err
			}
			if !valid {
				return errors.New("global conversation read entry has incompatible ownership or privileges")
			}
		}
		return nil
	})
}
