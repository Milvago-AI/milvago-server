package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// The passage of time and policy changes invalidate views even without a new
// source write. Use separate index ranges for expiry and each policy direction,
// rather than repeatedly scanning every retained bucket on an idle instance.
func enqueuePresenceRefreshBatch(ctx context.Context, pool *pgxpool.Pool, org string, limit int) (int64, error) {
	if !readmodelUUIDPattern.MatchString(org) || limit < 1 || limit > 500 {
		return 0, errors.New("invalid presence refresh batch")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := tenantTx(ctx, pool, org)
	if err != nil {
		return 0, err
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return 0, err
	}
	if err = sharedBarrier(ctx, tx, org, true); err != nil {
		return 0, err
	}
	var days int
	if err = tx.QueryRow(ctx, `SELECT days FROM public.readmodel_lock_parents($1) AS s(days)`, org).Scan(&days); err != nil {
		return 0, err
	}
	if days < 1 || days > maxDataRetentionDays {
		return 0, errors.New("invalid presence refresh retention")
	}
	identity, err := readReadmodelIdentityPolicy(ctx, tx, org)
	if err != nil {
		return 0, err
	}
	// Do not lock a model row before its marker: the publisher uses the opposite
	// order. A concurrent refresh may enqueue redundant work, which is harmless.
	// All relations below use the fixed hash layout. Reuse these plans instead
	// of replanning every idle coordinator poll; no temporal source is read here.
	if _, err = tx.Exec(ctx, `SET LOCAL plan_cache_mode=auto`); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `WITH expiry AS (
 SELECT b.device_id,b.bucket_start,b.valid_until queued_at FROM public.readmodel_presence_buckets b
 WHERE b.organization_id=$1 AND b.valid_until<=statement_timestamp()
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_work w WHERE w.organization_id=b.organization_id AND w.device_id=b.device_id AND w.device_scoped AND w.family='shadow' AND w.bucket_start=b.bucket_start)
 ORDER BY b.valid_until,b.device_id,b.bucket_start LIMIT $3
 ), shorter AS (
 SELECT b.device_id,b.bucket_start,statement_timestamp() queued_at FROM public.readmodel_presence_buckets b
 WHERE b.organization_id=$1 AND b.retention_days>$2
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_work w WHERE w.organization_id=b.organization_id AND w.device_id=b.device_id AND w.device_scoped AND w.family='shadow' AND w.bucket_start=b.bucket_start)
 ORDER BY b.retention_days,b.device_id,b.bucket_start LIMIT $3
 ), longer AS (
 SELECT b.device_id,b.bucket_start,statement_timestamp() queued_at FROM public.readmodel_presence_buckets b
 WHERE b.organization_id=$1 AND b.retention_days<$2
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_work w WHERE w.organization_id=b.organization_id AND w.device_id=b.device_id AND w.device_scoped AND w.family='shadow' AND w.bucket_start=b.bucket_start)
 ORDER BY b.retention_days,b.device_id,b.bucket_start LIMIT $3
 ), retired AS (
 SELECT b.device_id,b.bucket_start,b.bucket_start+interval '1 hour'+$4::integer*interval '24 hours' queued_at FROM public.readmodel_presence_buckets b
 WHERE b.organization_id=$1 AND b.bucket_start<date_trunc('hour',statement_timestamp()-$4::integer*interval '24 hours','UTC')
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_work w WHERE w.organization_id=b.organization_id AND w.device_id=b.device_id AND w.device_scoped AND w.family='shadow' AND w.bucket_start=b.bucket_start)
 ORDER BY b.bucket_start,b.device_id LIMIT $3
 ), identities AS (
 SELECT * FROM public.readmodel_account_refresh_keys($1,$5::integer,$3::integer)
 ), due AS (
 SELECT device_id,bucket_start,min(queued_at) queued_at
 FROM (SELECT * FROM expiry UNION ALL SELECT * FROM shorter UNION ALL SELECT * FROM longer UNION ALL SELECT * FROM retired UNION ALL SELECT * FROM identities) candidates
 GROUP BY device_id,bucket_start ORDER BY min(queued_at),device_id,bucket_start LIMIT $3
 ), devices AS MATERIALIZED (
 SELECT id FROM public.readmodel_lock_devices($1,ARRAY(SELECT DISTINCT device_id FROM due ORDER BY device_id),true) AS d(id)
 ) INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,queued_at)
 SELECT $1,b.device_id,true,'shadow',b.bucket_start,b.queued_at FROM due b JOIN devices d ON d.id=b.device_id
 ORDER BY b.device_id,b.bucket_start
 ON CONFLICT ON CONSTRAINT readmodel_work_pkey DO UPDATE SET dirty_models=readmodel_work.dirty_models | excluded.dirty_models
 WHERE readmodel_work.dirty_models<>(readmodel_work.dirty_models | excluded.dirty_models)`, org, days, limit, maxDataRetentionDays, identity.Days)
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
