package app

import (
	"context"
	_ "embed"

	"github.com/jackc/pgx/v5"
)

//go:embed event_fact_time.sql
var eventFactTimeSQL string

func initializeEventFactTime(ctx context.Context, tx pgx.Tx, role string) error {
	if err := initializeBoundedReadMigration(ctx, tx, eventFactTimeSQL); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.bind_event_fact_time() FROM `+role)
	return err
}
