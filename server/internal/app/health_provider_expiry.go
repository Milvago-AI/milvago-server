package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Two separately bounded indexed prefixes cover clock expiry and an irreversible
// policy reduction. Nothing scans all of the still-retained provider history.
const healthProviderExpirySQL = `WITH due AS MATERIALIZED(
 SELECT device_id,report_id,received_at,provider FROM (
 (SELECT device_id,report_id,received_at,provider FROM public.health_provider_observations
 WHERE organization_id=$1 AND until_at<=statement_timestamp()
 ORDER BY until_at,device_id,report_id,received_at,provider LIMIT $2)
 UNION
 (SELECT device_id,report_id,received_at,provider FROM public.health_provider_observations
 WHERE organization_id=$1 AND received_at<(SELECT public.conversation_retained_after())
 ORDER BY received_at,device_id,report_id,provider LIMIT $2)) candidates
 ORDER BY device_id,report_id,received_at,provider LIMIT $2), parents AS MATERIALIZED(
 SELECT count(*) n FROM public.readmodel_lock_devices($1,ARRAY(SELECT DISTINCT device_id FROM due ORDER BY device_id),false)
 WHERE $3::boolean), locked AS MATERIALIZED(
 SELECT c.device_id,c.report_id,c.received_at,c.provider FROM due p JOIN public.health_provider_observations c
 ON c.organization_id=$1 AND c.device_id=p.device_id AND c.report_id=p.report_id AND c.received_at=p.received_at AND c.provider=p.provider
 WHERE NOT $3::boolean OR (SELECT n FROM parents)=(SELECT count(DISTINCT device_id) FROM due)
 ORDER BY c.device_id,c.report_id,c.received_at,c.provider LIMIT $2 FOR UPDATE OF c SKIP LOCKED)
 DELETE FROM public.health_provider_observations c USING locked p WHERE c.organization_id=$1
 AND c.device_id=p.device_id AND c.report_id=p.report_id AND c.received_at=p.received_at AND c.provider=p.provider`

func purgeHealthProviderObservationsBatch(ctx context.Context, pool *pgxpool.Pool, org string, maximum int) (removed int64, resultErr error) {
	if !readmodelUUIDPattern.MatchString(org) || maximum < 1 || maximum > 5000 {
		return 0, errors.New("invalid health provider expiry scope")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := tenantTx(ctx, pool, org)
	if err != nil {
		return 0, err
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return 0, err
	}
	if err = sharedBarrier(ctx, tx, org, true); err != nil {
		return 0, err
	}
	// Audit insertion references the organization. Pin its native FK parents
	// before derived rows so organization deletion cannot invert that order.
	var days int
	if err = tx.QueryRow(ctx, `SELECT * FROM public.readmodel_lock_parents($1)`, org).Scan(&days); err != nil {
		return 0, err
	}
	active, err := requireHealthProviderObservationWriters(ctx, tx, org)
	if err != nil {
		return 0, err
	}
	if active && maximum > 500 {
		maximum = 500
	}
	// The private source has a fixed hash layout, with two bounded native index
	// prefixes. Reuse their parameterized plan across idle collection sweeps.
	if _, err = tx.Exec(ctx, `SET LOCAL plan_cache_mode=force_generic_plan`); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, healthProviderExpirySQL, org, maximum, active)
	if err != nil {
		return 0, err
	}
	removed = tag.RowsAffected()
	if removed > int64(maximum) {
		return 0, errors.New("health provider expiry exceeded its root bound")
	}
	if removed > 0 {
		if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details)
 VALUES($1,'system','retention.purge','organization',jsonb_build_object('health_provider_observations',$2::bigint))`, org, removed); err != nil {
			return 0, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, err
	}
	return removed, nil
}
