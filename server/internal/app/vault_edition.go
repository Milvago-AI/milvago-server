package app

import (
	"context"
	"github.com/jackc/pgx/v5"
)

func (*App) migrateEditionSecrets(context.Context, pgx.Tx, *contentVault, string) (int, error) {
	return 0, nil
}
