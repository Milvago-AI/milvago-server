package app

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Explicit pg_temp placement keeps temporary relation/type names behind the
// catalog. An initialization error requires the caller to roll back its tx.
func withConversationGlobalCatalog(ctx context.Context, tx pgx.Tx, initialize func() error) error {
	var previous string
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.current_setting('search_path')`).Scan(&previous); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('search_path','pg_catalog, pg_temp',true)`); err != nil {
		return err
	}
	if err := initialize(); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('search_path',$1,true)`, previous)
	return err
}
