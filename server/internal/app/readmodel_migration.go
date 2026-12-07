package app

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Source triggers become visible together with their model and restricted
// consumer grants. Family activation follows delivery of its actual consumer.
func initializeRuntimeReadmodels(ctx context.Context, pool *pgxpool.Pool, runtimeRole, projectorRole string) error {
	// A flat-source upgrade reaches this entry after copying into native daily
	// storage. Prepare source indexes online before creating its first models.
	if err := prepareProductionReadmodelSourceIndexes(ctx, pool); err != nil {
		return err
	}
	if err := prepareProductionHealthSourceIndexes(ctx, pool); err != nil {
		return err
	}
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var global bool
	if err = tx.QueryRow(ctx, `SELECT to_regclass('public.readmodel_conversation_global') IS NOT NULL`).Scan(&global); err != nil {
		return err
	}
	if global {
		// Release the sole migration connection before online index passes.
		if err = tx.Rollback(ctx); err != nil {
			return err
		}
		return initializeProductionReadmodels(ctx, pool, runtimeRole, projectorRole)
	}
	if err = initializeLegacyRuntimeReadmodels(ctx, tx, runtimeRole, projectorRole); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func initializeLegacyRuntimeReadmodels(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	role := pgx.Identifier{runtimeRole}.Sanitize()
	if err := initializeReadmodelOutboxFamilies(ctx, tx, role, []string{"shadow"}); err != nil {
		return err
	}
	if err := initializeReadmodelPresence(ctx, tx, role); err != nil {
		return err
	}
	if err := initializePresenceSnapshots(ctx, tx, runtimeRole, projectorRole); err != nil {
		return err
	}
	if err := initializeConversationDirectory(ctx, tx, runtimeRole, projectorRole); err != nil {
		return err
	}
	if err := initializeReadmodelProjector(ctx, tx, projectorRole); err != nil {
		return err
	}
	if err := revokeLegacyReadmodelReadiness(ctx, tx, role); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.readmodel_projector_ready(bigint) TO `+role)
	return err
}
