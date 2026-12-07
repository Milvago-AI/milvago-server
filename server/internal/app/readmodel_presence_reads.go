package app

import (
	"context"
	_ "embed"

	"github.com/jackc/pgx/v5"
)

//go:embed readmodel_presence_reads.sql
var readmodelPresenceReadsSQL string

//go:embed readmodel_presence_fragments.sql
var readmodelPresenceFragmentsSQL string

func initializePresenceReads(ctx context.Context, tx pgx.Tx, role string) error {
	if _, err := tx.Exec(ctx, readmodelPresenceFragmentsSQL); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, readmodelPresenceReadsSQL); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.read_presence_fragments(uuid,text,timestamptz,timestamptz) FROM `+role+`;
 GRANT EXECUTE ON FUNCTION public.read_presence_devices(uuid,text,timestamptz,timestamptz) TO `+role)
	return err
}
