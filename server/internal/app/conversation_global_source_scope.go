package app

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Call after the privacy barrier, before any source or source-reference SQL.
// A nonblocking coordinator prevents waiting for DROP while retaining parents
// that DROP itself needs. It remains held until this transaction ends.
func pinConversationGlobalSourceScope(ctx context.Context, tx pgx.Tx, org string) error {
	return pinConversationGlobalSourceCoordinator(ctx, tx, org, false)
}

func pinConversationGlobalProjectorSourceScope(ctx context.Context, tx pgx.Tx, org string) error {
	return pinConversationGlobalSourceCoordinator(ctx, tx, org, true)
}

func pinConversationGlobalSourceCoordinator(ctx context.Context, tx pgx.Tx, org string, projector bool) error {
	signature, query := "public.try_conversation_global_ingest_scope(uuid)", `SELECT public.try_conversation_global_ingest_scope($1)`
	if projector {
		signature, query = "public.try_conversation_global_scope(uuid,boolean)", `SELECT public.try_conversation_global_scope($1,false)`
	}
	var installed, entry bool
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.to_regclass('public.readmodel_conversation_global_epoch') IS NOT NULL,
 pg_catalog.to_regprocedure($1) IS NOT NULL`, signature).Scan(&installed, &entry); err != nil {
		return err
	}
	if !installed {
		return nil
	}
	if !entry {
		return &pgconn.PgError{Code: "55000", ConstraintName: "milvago_partition_ready", Message: "conversation source coordinator is not installed"}
	}
	var held bool
	if err := tx.QueryRow(ctx, query, org).Scan(&held); err != nil {
		return err
	}
	if !held {
		return &pgconn.PgError{Code: "55P03", ConstraintName: "milvago_conversation_retirement", Message: "conversation source retirement is pending"}
	}
	return nil
}
