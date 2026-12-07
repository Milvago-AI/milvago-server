package app

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
)

//go:embed inventory_projection.sql
var inventoryProjectionSQL string

func initializeInventoryProjection(ctx context.Context, tx pgx.Tx, role string) error {
	if err := initializeBoundedReadMigration(ctx, tx, inventoryProjectionSQL); err != nil {
		return err
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT i.indisvalid AND i.indisready
 AND i.indrelid='public.shadow_events'::regclass AND am.amname='btree'
 AND i.indnkeyatts=4 AND i.indnatts=7
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY k(attnum,n)
 JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum ORDER BY k.n)
 =ARRAY['organization_id','provider','device_id','user_key','action','occurred_at','id']
 AND pg_get_expr(i.indpred,i.indrelid)='(detector = ''presence''::text)'
 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am am ON am.oid=c.relam
 WHERE i.indexrelid=to_regclass('public.shadow_events_presence_cover')`).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("presence covering index has an incompatible definition")
	}
	_, err := tx.Exec(ctx, `REVOKE ALL ON public.detector_candidate_observations,public.storage_backfills FROM `+role+`; REVOKE ALL ON FUNCTION public.project_detector_candidates() FROM `+role+`; GRANT SELECT ON public.detector_candidate_observations TO `+role+`; GRANT EXECUTE ON FUNCTION public.milvago_storage_ready() TO `+role)
	return err
}
