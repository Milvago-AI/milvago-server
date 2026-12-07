package app

import (
	"context"
	_ "embed"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

//go:embed conversation_global_ingest.sql
var conversationGlobalIngestSQL string

func initializeConversationGlobalIngest(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	return withConversationGlobalCatalog(ctx, tx, func() error { return initializeConversationGlobalIngestCatalog(ctx, tx, runtimeRole, projectorRole) })
}

func initializeConversationGlobalIngestCatalog(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if err := initializeBoundedReadMigration(ctx, tx, conversationGlobalIngestSQL); err != nil {
		return err
	}
	const signature = "try_conversation_global_ingest_scope(uuid)"
	for _, role := range []string{runtimeRole, projectorRole} {
		if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.`+signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.`+signature+` TO `+pgx.Identifier{runtimeRole}.Sanitize()); err != nil {
		return err
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT (p.proowner=current_user::regrole AND p.prosecdef AND p.proisstrict AND p.provolatile='v' AND p.proparallel='u'
 AND p.prorettype='boolean'::regtype AND NOT p.proretset AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto'] AND cardinality(p.proconfig)=2
 AND has_function_privilege($1,p.oid,'EXECUTE') AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
 WHERE a.grantee<>p.proowner AND NOT(a.grantee=$1::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))) IS TRUE
 FROM pg_proc p WHERE p.oid='public.try_conversation_global_ingest_scope(uuid)'::regprocedure`, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("global conversation source coordinator has incompatible privileges")
	}
	// Preserve the compiled signature and payload of the local edition.
	const marker = " WITH plan_guard AS MATERIALIZED"
	if strings.Count(ingestPipelineDDL, marker) != 1 {
		return errors.New("global conversation fact source contract changed")
	}
	ddl := strings.Replace(ingestPipelineDDL, marker, ` IF NOT public.try_conversation_global_ingest_scope($1) THEN
  RAISE EXCEPTION USING ERRCODE='55P03',CONSTRAINT='milvago_conversation_retirement',MESSAGE='conversation source retirement is pending';
 END IF;
`+marker, 1)
	return initializeIngestPipelineVariant(ctx, tx, pgx.Identifier{runtimeRole}.Sanitize(), ddl, true)
}
