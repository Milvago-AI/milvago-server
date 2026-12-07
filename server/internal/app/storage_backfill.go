package app

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A storage job may tighten an operator's limits, but must never relax them.
// Zero is unlimited. Read only the three GUCs, without materializing the full
// pg_settings catalogue on every small worker transaction.
func boundStorageTransaction(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT set_config(b.name,least(coalesce(nullif(extract(epoch FROM current_setting(b.name)::interval)*1000,0),b.ms),b.ms)::bigint::text||'ms',true)
 FROM (VALUES('lock_timeout',500::bigint),('statement_timeout',5000::bigint),('idle_in_transaction_session_timeout',10000::bigint)) b(name,ms);
 SET LOCAL plan_cache_mode=force_custom_plan`)
	return err
}

// Each checkpoint commits with its derived rows. Startup cancellation therefore
// loses at most one bounded batch; the next migration invocation resumes it.
func resumeStorageBackfills(ctx context.Context, pool *pgxpool.Pool) error {
	for _, task := range []string{"inventory_candidates_v1", "event_registry_v1", "content_event_time_v1", "dlp_event_time_v1", "health_registry_v1", "legacy_registry_v1", "audit_registry_v1", "audit_outbox_time_v1", "dlp_registry_v1"} {
		for {
			done, err := storageBackfillBatch(ctx, pool, task, 500)
			if err != nil {
				return fmt.Errorf("%s backfill: %w", task, err)
			}
			if done {
				break
			}
		}
	}
	return nil
}

func inventoryProjectionBatch(ctx context.Context, pool *pgxpool.Pool, limit int) (bool, error) {
	return storageBackfillBatch(ctx, pool, "inventory_candidates_v1", limit)
}

func storageBackfillBatch(ctx context.Context, pool *pgxpool.Pool, task string, limit int) (bool, error) {
	if limit < 1 || limit > 500 {
		return false, fmt.Errorf("invalid storage backfill batch size")
	}
	if task != "inventory_candidates_v1" && task != "event_registry_v1" && task != "content_event_time_v1" && task != "dlp_event_time_v1" && task != "health_registry_v1" && task != "legacy_registry_v1" && task != "audit_registry_v1" && task != "audit_outbox_time_v1" && task != "dlp_registry_v1" {
		return false, fmt.Errorf("invalid storage backfill task")
	}
	tx, err := beginDatabaseTx(ctx, pool)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return false, err
	}
	var completed, cursorSet bool
	var org, device, report string
	err = tx.QueryRow(ctx, `SELECT completed,organization_id::text,device_id::text,report_id::text,cursor_set FROM public.storage_backfills WHERE task=$1 FOR UPDATE`, task).Scan(&completed, &org, &device, &report, &cursorSet)
	if err != nil {
		return false, err
	}
	if completed {
		return true, tx.Commit(ctx)
	}
	var nextOrg string
	if err = tx.QueryRow(ctx, `SELECT coalesce((SELECT id::text FROM public.organizations WHERE id >= $1::uuid ORDER BY id LIMIT 1),'')`, org).Scan(&nextOrg); err != nil {
		return false, err
	}
	if nextOrg == "" {
		if _, err = tx.Exec(ctx, `UPDATE public.storage_backfills SET completed=true,updated_at=clock_timestamp() WHERE task=$1`, task); err != nil {
			return false, err
		}
		return true, tx.Commit(ctx)
	}
	if nextOrg != org {
		device, report = "00000000-0000-0000-0000-000000000000", "00000000-0000-0000-0000-000000000000"
		cursorSet = false
	}
	org = nextOrg
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, org); err != nil {
		return false, err
	}
	if task == "content_event_time_v1" || task == "dlp_event_time_v1" {
		if err = sharedBarrier(ctx, tx, org, true); err != nil {
			return false, err
		}
	}
	var rows int
	query := `WITH batch AS MATERIALIZED (
 SELECT organization_id,device_id,id,payload,window_end,received_at FROM public.detector_health
 WHERE organization_id=$1 AND (device_id,id)>($2::uuid,$3::uuid)
 ORDER BY device_id,id LIMIT $4 FOR SHARE
 ), written AS (
 INSERT INTO public.detector_candidate_observations(organization_id,device_id,report_id,domain,observations,window_end,received_at)
 SELECT h.organization_id,h.device_id,h.id,p->>'domain',sum((p->>'count')::bigint)::bigint,h.window_end,h.received_at
 FROM batch h CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(h.payload->'candidates')='array' THEN h.payload->'candidates' ELSE '[]'::jsonb END) p
 GROUP BY h.organization_id,h.device_id,h.id,p->>'domain',h.window_end,h.received_at
 ON CONFLICT DO NOTHING RETURNING report_id
 ) SELECT (SELECT count(*) FROM batch),
 coalesce((SELECT device_id::text FROM batch ORDER BY device_id DESC,id DESC LIMIT 1),$2::text),
 coalesce((SELECT id::text FROM batch ORDER BY device_id DESC,id DESC LIMIT 1),$3::text)`
	if task == "event_registry_v1" {
		query = `WITH batch AS MATERIALIZED (
 SELECT organization_id,device_id,id,occurred_at FROM public.shadow_events
 WHERE organization_id=$1 AND (device_id,id)>($2::uuid,$3::uuid)
 ORDER BY device_id,id LIMIT $4 FOR SHARE
 ), written AS (
 INSERT INTO public.event_registry(organization_id,device_id,event_id,occurred_at)
 SELECT organization_id,device_id,id,occurred_at FROM batch
 ON CONFLICT DO NOTHING RETURNING event_id
 ) SELECT (SELECT count(*) FROM batch),
 coalesce((SELECT device_id::text FROM batch ORDER BY device_id DESC,id DESC LIMIT 1),$2::text),
 coalesce((SELECT id::text FROM batch ORDER BY device_id DESC,id DESC LIMIT 1),$3::text)`
	}
	if task == "content_event_time_v1" {
		query = `WITH batch AS MATERIALIZED (
 SELECT organization_id,device_id,event_id AS id FROM public.shadow_content
 WHERE organization_id=$1 AND event_occurred_at IS NULL AND (device_id,event_id)>($2::uuid,$3::uuid)
 ORDER BY device_id,event_id LIMIT $4 FOR UPDATE
 ), written AS (
 UPDATE public.shadow_content c SET event_occurred_at=r.occurred_at FROM batch b
 JOIN public.event_registry r ON (r.organization_id,r.device_id,r.event_id)=(b.organization_id,b.device_id,b.id)
 WHERE (c.organization_id,c.device_id,c.event_id)=(b.organization_id,b.device_id,b.id) RETURNING c.event_id
 ) SELECT CASE WHEN (SELECT count(*) FROM batch)=(SELECT count(*) FROM written) THEN (SELECT count(*) FROM batch) ELSE -1 END,
 coalesce((SELECT device_id::text FROM batch ORDER BY device_id DESC,id DESC LIMIT 1),$2::text),
 coalesce((SELECT id::text FROM batch ORDER BY device_id DESC,id DESC LIMIT 1),$3::text)`
	}
	if task == "dlp_event_time_v1" {
		query = `WITH batch AS MATERIALIZED (
 SELECT organization_id,id,device_id,event_id,occurred_at FROM public.dlp_decisions
 WHERE organization_id=$1 AND event_occurred_at IS NULL AND id>$3::uuid
 ORDER BY id LIMIT $4 FOR UPDATE
 ), written AS (
 UPDATE public.dlp_decisions d SET event_occurred_at=CASE WHEN b.event_id IS NULL THEN b.occurred_at ELSE r.occurred_at END FROM batch b
 LEFT JOIN public.event_registry r ON (r.organization_id,r.device_id,r.event_id)=(b.organization_id,b.device_id,b.event_id)
 WHERE (d.organization_id,d.id)=(b.organization_id,b.id) RETURNING d.id
 ) SELECT CASE WHEN (SELECT count(*) FROM batch)=(SELECT count(*) FROM written) THEN (SELECT count(*) FROM batch) ELSE -1 END,
 $2::text,coalesce((SELECT id::text FROM batch ORDER BY id DESC LIMIT 1),$3::text)`
	}
	if task == "health_registry_v1" || task == "legacy_registry_v1" {
		table, family, at, fingerprint := "detector_health", "health", "received_at", "sha256(convert_to(payload::text,'UTF8'))"
		if task == "legacy_registry_v1" {
			table, family, at, fingerprint = "events", "legacy", "occurred_at", "NULL::bytea"
		}
		query = `WITH batch AS MATERIALIZED (
 SELECT organization_id,device_id,id,` + at + ` AS at,` + fingerprint + ` AS fingerprint FROM public.` + table + `
 WHERE organization_id=$1 AND (device_id,id)>($2::uuid,$3::uuid)
 ORDER BY device_id,id LIMIT $4 FOR SHARE
 ), written AS (
 INSERT INTO public.ingest_registry(family,organization_id,device_id,fact_id,occurred_at,fingerprint)
 SELECT '` + family + `',organization_id,device_id,id,at,fingerprint FROM batch
 ON CONFLICT(family,organization_id,device_id,fact_id) DO UPDATE SET occurred_at=ingest_registry.occurred_at
 WHERE ingest_registry.occurred_at=excluded.occurred_at AND ingest_registry.fingerprint IS NOT DISTINCT FROM excluded.fingerprint RETURNING fact_id
 ) SELECT CASE WHEN (SELECT count(*) FROM batch)=(SELECT count(*) FROM written) THEN (SELECT count(*) FROM batch) ELSE -1 END,
 coalesce((SELECT device_id::text FROM batch ORDER BY device_id DESC,id DESC LIMIT 1),$2::text),
 coalesce((SELECT id::text FROM batch ORDER BY device_id DESC,id DESC LIMIT 1),$3::text)`
	}
	if task == "audit_registry_v1" {
		query = `WITH batch AS MATERIALIZED (SELECT organization_id,id,occurred_at FROM public.audit WHERE organization_id=$1 AND id>$3::uuid ORDER BY id LIMIT $4 FOR SHARE),
 written AS (INSERT INTO public.audit_registry(id,organization_id,occurred_at) SELECT id,organization_id,occurred_at FROM batch
 ON CONFLICT(id) DO UPDATE SET occurred_at=audit_registry.occurred_at WHERE audit_registry.organization_id=excluded.organization_id AND audit_registry.occurred_at=excluded.occurred_at RETURNING id)
 SELECT CASE WHEN (SELECT count(*) FROM batch)=(SELECT count(*) FROM written) THEN (SELECT count(*) FROM batch) ELSE -1 END,
 $2::text,coalesce((SELECT id::text FROM batch ORDER BY id DESC LIMIT 1),$3::text)`
	}
	if task == "audit_outbox_time_v1" {
		query = `WITH batch AS MATERIALIZED (SELECT organization_id,audit_id AS id FROM public.privacy_audit_outbox WHERE organization_id=$1 AND audit_occurred_at IS NULL AND audit_id>$3::uuid ORDER BY audit_id LIMIT $4 FOR UPDATE),
 written AS (UPDATE public.privacy_audit_outbox q SET audit_occurred_at=r.occurred_at FROM batch b JOIN public.audit_registry r ON (r.organization_id,r.id)=(b.organization_id,b.id)
 WHERE (q.organization_id,q.audit_id)=(b.organization_id,b.id) RETURNING q.audit_id)
 SELECT CASE WHEN (SELECT count(*) FROM batch)=(SELECT count(*) FROM written) THEN (SELECT count(*) FROM batch) ELSE -1 END,
 $2::text,coalesce((SELECT id::text FROM batch ORDER BY id DESC LIMIT 1),$3::text)`
	}
	if task == "dlp_registry_v1" {
		query = `WITH batch AS MATERIALIZED (SELECT organization_id,id,device_id,event_id,policy_fingerprint,occurred_at FROM public.dlp_decisions WHERE organization_id=$1 AND id>$3::uuid ORDER BY id LIMIT $4 FOR SHARE),
 ids AS (INSERT INTO public.dlp_registry(organization_id,id,occurred_at) SELECT organization_id,id,occurred_at FROM batch
 ON CONFLICT(organization_id,id) DO UPDATE SET occurred_at=dlp_registry.occurred_at WHERE dlp_registry.occurred_at=excluded.occurred_at RETURNING id),
 keys AS (INSERT INTO public.dlp_event_registry(organization_id,device_id,event_id,policy_fingerprint,decision_id,occurred_at)
 SELECT organization_id,device_id,event_id,decode(policy_fingerprint,'hex'),id,occurred_at FROM batch WHERE device_id IS NOT NULL AND event_id IS NOT NULL
 ON CONFLICT(organization_id,device_id,event_id,policy_fingerprint) DO UPDATE SET decision_id=dlp_event_registry.decision_id
 WHERE dlp_event_registry.decision_id=excluded.decision_id AND dlp_event_registry.occurred_at=excluded.occurred_at RETURNING decision_id)
 SELECT CASE WHEN (SELECT count(*) FROM batch)=(SELECT count(*) FROM ids) AND (SELECT count(*) FROM batch WHERE device_id IS NOT NULL AND event_id IS NOT NULL)=(SELECT count(*) FROM keys) THEN (SELECT count(*) FROM batch) ELSE -1 END,
 $2::text,coalesce((SELECT id::text FROM batch ORDER BY id DESC LIMIT 1),$3::text)`
	}
	if !cursorSet {
		query = strings.Replace(query, " AND (device_id,id)>($2::uuid,$3::uuid)", "", 1)
		query = strings.Replace(query, " AND (device_id,event_id)>($2::uuid,$3::uuid)", "", 1)
		query = strings.Replace(query, " AND id>$3::uuid", "", 1)
		query = strings.Replace(query, " AND audit_id>$3::uuid", "", 1)
	}
	err = tx.QueryRow(ctx, query, org, device, report, limit).Scan(&rows, &device, &report)
	if err != nil {
		return false, err
	}
	if rows < 0 {
		return false, fmt.Errorf("storage backfill encountered an unresolved or conflicting stable locator")
	}
	if rows > 0 {
		cursorSet = true
	}
	if rows < limit {
		if err = tx.QueryRow(ctx, `SELECT coalesce((SELECT id::text FROM public.organizations WHERE id > $1::uuid ORDER BY id LIMIT 1),'')`, org).Scan(&nextOrg); err != nil {
			return false, err
		}
		if nextOrg == "" {
			completed = true
		} else {
			org, device, report = nextOrg, "00000000-0000-0000-0000-000000000000", "00000000-0000-0000-0000-000000000000"
			cursorSet = false
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE public.storage_backfills SET organization_id=$1,device_id=$2,report_id=$3,completed=$4,cursor_set=$6,updated_at=clock_timestamp() WHERE task=$5`, org, device, report, completed, task, cursorSet); err != nil {
		return false, err
	}
	return completed, tx.Commit(ctx)
}
