package app

import (
	"context"
	_ "embed"

	"github.com/jackc/pgx/v5"
)

//go:embed business_retention.sql
var businessRetentionSQL string

func initializeBusinessRetention(ctx context.Context, tx pgx.Tx, role string) error {
	if err := initializeBoundedReadMigration(ctx, tx, businessRetentionSQL); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.business_fact_expiry() FROM `+role)
	return err
}
