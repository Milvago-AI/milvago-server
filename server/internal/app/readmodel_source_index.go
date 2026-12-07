package app

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

func validatePresenceSourceIndex(ctx context.Context, tx pgx.Tx) error {
	for _, index := range []struct {
		name    string
		keys    int
		columns []string
	}{
		{"shadow_events_presence_device_time", 3, []string{"organization_id", "device_id", "occurred_at"}},
		{"shadow_events_presence_cover", 4, []string{"organization_id", "provider", "device_id", "user_key", "action", "occurred_at", "id"}},
	} {
		if err := validatePresenceIndexDefinition(ctx, tx, index.name, index.keys, index.columns); err != nil {
			return err
		}
	}
	return nil
}

func validatePresenceIndexDefinition(ctx context.Context, tx pgx.Tx, name string, keys int, columns []string) error {
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND i.indisvalid AND i.indisready AND NOT i.indisunique
 AND i.indrelid='public.shadow_events'::regclass AND am.amname='btree' AND i.indnkeyatts=$2 AND i.indnatts=cardinality($3::text[]) AND i.indexprs IS NULL
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=p.attnum ORDER BY p.n)=$3::text[]
 AND pg_get_expr(i.indpred,i.indrelid)='(detector = ''presence''::text)'
 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am am ON am.oid=c.relam WHERE i.indexrelid=to_regclass('public.'||$1)`, name, keys, columns).Scan(&valid); err != nil {
		return err
	} else if !valid {
		return errors.New("presence source index has an incompatible definition")
	}
	return nil
}

// The existing covering index serves long-history readers. Replace its smaller
// duplicate with a device/time prefix for bounded reconstruction and backfill.
func initializePresenceSourceIndex(ctx context.Context, tx pgx.Tx) error {
	if err := initializeBoundedReadMigration(ctx, tx, `CREATE INDEX IF NOT EXISTS shadow_events_presence_device_time ON public.shadow_events(organization_id,device_id,occurred_at) WHERE detector='presence'`); err != nil {
		return err
	}
	if err := validatePresenceSourceIndex(ctx, tx); err != nil {
		return err
	}
	var duplicate bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.shadow_events_presence_inventory') IS NOT NULL`).Scan(&duplicate); err != nil {
		return err
	}
	if duplicate {
		if err := validatePresenceIndexDefinition(ctx, tx, "shadow_events_presence_inventory", 4, []string{"organization_id", "provider", "device_id", "user_key", "action", "occurred_at"}); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DROP INDEX public.shadow_events_presence_inventory`)
		return err
	}
	return nil
}
