package app

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// A complete independently delivered health consumer may coexist with global
// conversation projection. Merely installing the old candidate queue is not enough.
const healthAggregateCatalogReadySQL = `SELECT
 (SELECT count(*)=7 AND bool_and(c.relowner=current_user::regrole AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND c.relkind=CASE WHEN c.relname IN('health_provider_observations','health_provider_device_totals') THEN 'p'::"char" ELSE 'r'::"char" END)
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname IN(
 'health_projection_work','health_projection_backfills','health_provider_observations','health_provider_epochs',
 'health_provider_device_totals','health_provider_totals','health_provider_backfills'))
 AND (SELECT count(*)=12 AND bool_and(p.proowner=current_user::regrole) FROM unnest(ARRAY[
 'public.publish_health_projection_hours(uuid,uuid[],timestamptz[],integer)',
 'public.publish_health_projection_reports(uuid,uuid,timestamptz,integer)',
 'public.enqueue_health_projection_backfill(uuid,date,integer)','public.readmodel_health_privacy_level(uuid)',
 'public.prepare_health_provider_epoch(uuid,integer)','public.classify_health_provider_reports(uuid,jsonb)',
 'public.health_provider_state(timestamptz,timestamptz,timestamptz,timestamptz,timestamptz,integer,integer,timestamptz)',
 'public.project_health_provider_observations()','public.project_health_provider_device_totals()',
 'public.require_health_provider_observation_writers()','public.read_health_provider_totals(uuid,integer)',
 'public.read_health_provider_history(uuid,timestamptz,timestamptz)'])s(signature) JOIN pg_proc p ON p.oid=to_regprocedure(s.signature))
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.detector_health'::regclass AND tgname='health_projection_hour_fence'
 AND NOT tgisinternal AND tgenabled='O' AND tgtype=31 AND tgfoid=to_regprocedure('public.queue_health_projection_hour()')
 AND tgnargs=0 AND tgqual IS NULL AND cardinality(tgattr)=0 AND NOT tgdeferrable)
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.detector_health'::regclass AND tgname='health_projection_report_queue'
 AND NOT tgisinternal AND tgenabled='O' AND tgtype=29 AND tgfoid=to_regprocedure('public.queue_health_projection_report()')
 AND tgnargs=0 AND tgqual IS NULL AND cardinality(tgattr)=0 AND NOT tgdeferrable)
 AND NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.detector_health'::regclass AND tgname='queue_readmodel_change' AND NOT tgisinternal)`

func healthAggregateCatalogReady(ctx context.Context, tx pgx.Tx) (bool, error) {
	var ready bool
	err := tx.QueryRow(ctx, healthAggregateCatalogReadySQL).Scan(&ready)
	return ready, err
}
