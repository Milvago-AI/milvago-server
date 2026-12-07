package app

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

const legacyHealthProviderCountersSQL = `WITH counters AS (
  SELECT h.device_id,coalesce((h.payload->>'catalog_revision')::bigint,0) revision,c->>'provider' provider,
   coalesce((c->>'navigations')::bigint,0) navigations,coalesce((c->>'prompts_network')::bigint,0) network,coalesce((c->>'prompts_dom')::bigint,0) dom,coalesce((c->>'responses_dom')::bigint,0) responses,
   h.window_end>now()-$1::interval AS current
  FROM detector_health h CROSS JOIN LATERAL jsonb_array_elements(h.payload->'providers') c
  WHERE h.window_end>now()-$1::interval-interval '7 days'
  AND h.received_at>=(SELECT public.conversation_retained_after()) AND h.received_at<=statement_timestamp()
  AND coalesce(h.expires_at,h.received_at+interval '30 days')>statement_timestamp()
  AND h.window_end<=now()+interval '1 minute')
 SELECT provider,revision,
  count(DISTINCT device_id) FILTER(WHERE current AND navigations>0),
  coalesce(sum(navigations) FILTER(WHERE current),0),coalesce(sum(network) FILTER(WHERE current),0),coalesce(sum(dom) FILTER(WHERE current),0),coalesce(sum(responses) FILTER(WHERE current),0),
  coalesce(sum(network+dom) FILTER(WHERE NOT current),0)
 FROM counters GROUP BY provider,revision ORDER BY provider,revision DESC`

func queryDetectorHealthCounters(ctx context.Context, tx pgx.Tx, org string, hours int) (pgx.Rows, error) {
	installed, err := healthProviderServingInstallation(ctx, tx)
	if err != nil {
		return nil, err
	}

	if installed == 0 {
		return tx.Query(ctx, legacyHealthProviderCountersSQL, time.Duration(hours)*time.Hour)
	}
	if installed != 9 {
		return nil, apiError{503, "readmodel_not_ready", "The data is being prepared. Retry shortly."}
	}
	return tx.Query(ctx, `SELECT provider,revision,devices,navigations,network,dom,responses,previous_prompts
 FROM public.read_health_provider_totals($1,$2)`, org, hours)
}

const healthProviderServingObjectsSQL = `SELECT
 (to_regprocedure('public.read_health_provider_totals(uuid,integer)') IS NOT NULL)::integer+
 (to_regclass('public.health_provider_epochs') IS NOT NULL)::integer+
 (to_regclass('public.health_provider_device_totals') IS NOT NULL)::integer+
 (to_regclass('public.health_provider_totals') IS NOT NULL)::integer+
 (to_regclass('public.health_provider_backfills') IS NOT NULL)::integer+
 (to_regprocedure('public.classify_health_provider_reports(uuid,jsonb)') IS NOT NULL)::integer+
 (to_regprocedure('public.project_health_provider_observations()') IS NOT NULL)::integer+
 (to_regprocedure('public.project_health_provider_device_totals()') IS NOT NULL)::integer+
 (to_regprocedure('public.health_provider_state(timestamptz,timestamptz,timestamptz,timestamptz,timestamptz,integer,integer,timestamptz)') IS NOT NULL)::integer`

func healthProviderServingInstallation(ctx context.Context, tx pgx.Tx) (int, error) {
	var installed int
	err := tx.QueryRow(ctx, healthProviderServingObjectsSQL).Scan(&installed)
	return installed, err
}

const legacyHealthProviderHistorySQL = `SELECT c->>'provider',(payload->>'catalog_revision')::bigint,
 count(DISTINCT device_id) FILTER(WHERE window_end >= $3 AND coalesce((c->>'navigations')::bigint,0)>0),
 coalesce(sum((c->>'prompts_network')::bigint) FILTER(WHERE window_end >= $3),0),
 coalesce(sum((c->>'prompts_dom')::bigint) FILTER(WHERE window_end >= $3),0),
 coalesce(sum((c->>'navigations')::bigint) FILTER(WHERE window_end >= $3),0),
 coalesce(sum((c->>'prompts_network')::bigint+(c->>'prompts_dom')::bigint) FILTER(WHERE window_end < $3),0)
 FROM detector_health CROSS JOIN LATERAL jsonb_array_elements(payload->'providers') c
 WHERE window_end < $1 AND window_end >= $4
 AND received_at>=(SELECT public.conversation_retained_after()) AND received_at<=statement_timestamp()
 AND coalesce(expires_at,received_at+interval '30 days')>statement_timestamp()
 AND window_start >= $2
 GROUP BY c->>'provider',(payload->>'catalog_revision')::bigint`

func queryPublisherHealthCounters(ctx context.Context, tx pgx.Tx, dayEnd, since time.Time) (pgx.Rows, error) {
	installed, err := healthProviderServingInstallation(ctx, tx)
	if err != nil {
		return nil, err
	}
	var history bool
	if err = tx.QueryRow(ctx, `SELECT to_regprocedure('public.read_health_provider_history(uuid,timestamptz,timestamptz)') IS NOT NULL`).Scan(&history); err != nil {
		return nil, err
	}
	if installed == 0 && !history {
		return tx.Query(ctx, legacyHealthProviderHistorySQL, dayEnd, since, dayEnd.Add(-24*time.Hour), dayEnd.Add(-8*24*time.Hour))
	}
	if installed != 9 || !history {
		return nil, apiError{503, "readmodel_not_ready", "The data is being prepared. Retry shortly."}
	}
	var org string
	if err = tx.QueryRow(ctx, `SELECT coalesce(current_setting('milvago.organization_id',true),'')`).Scan(&org); err != nil {
		return nil, err
	}
	if !readmodelUUIDPattern.MatchString(org) {
		return nil, apiError{503, "readmodel_not_ready", "The data is being prepared. Retry shortly."}
	}
	return tx.Query(ctx, `SELECT provider,revision,devices,network,dom,navigations,previous_prompts
 FROM public.read_health_provider_history($1,$2,$3)`, org, dayEnd, since)
}
