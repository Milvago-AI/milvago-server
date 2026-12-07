package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const healthProviderBackfillDaysSQL = `WITH bounds AS MATERIALIZED(
 SELECT date_trunc('day',public.conversation_retained_after(),'UTC') AS from_at,
 date_trunc('day',statement_timestamp(),'UTC')+interval '24 hours' AS to_at)
 SELECT d.day FROM bounds b CROSS JOIN LATERAL generate_series(b.from_at,b.to_at-interval '24 hours',interval '24 hours')d(day)
 WHERE b.from_at>=date_trunc('day',statement_timestamp()-interval '1095 days','UTC') AND b.from_at<b.to_at
 AND NOT EXISTS(SELECT 1 FROM public.health_provider_backfills c WHERE c.organization_id=$1
 AND c.day=(d.day AT TIME ZONE 'UTC')::date AND c.complete) ORDER BY d.day DESC LIMIT 1`

// This private planner is independent of the older candidate-only cursor and
// includes older receipt days that may contain a recent observation window.
func nextHealthProviderBackfillDay(ctx context.Context, pool *pgxpool.Pool, org string) (time.Time, error) {
	day, _, err := planHealthProviderBackfill(ctx, pool, org, false)
	return day, err
}

func planHealthProviderBackfill(ctx context.Context, pool *pgxpool.Pool, org string, checkReady bool) (time.Time, bool, error) {
	if !readmodelUUIDPattern.MatchString(org) {
		return time.Time{}, false, errors.New("invalid provider coverage organization")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := beginReadmodelWork(ctx, pool, org)
	if err != nil {
		return time.Time{}, false, err
	}
	defer rollbackReadmodelWork(tx)
	active, err := requireHealthProviderObservationWriters(ctx, tx, org)
	if err != nil {
		return time.Time{}, false, err
	}
	if !active {
		return time.Time{}, false, errors.New("provider coverage protocol unavailable")
	}
	var day time.Time
	err = tx.QueryRow(ctx, healthProviderBackfillDaysSQL, org).Scan(&day)
	if !checkReady || !errors.Is(err, pgx.ErrNoRows) {
		return day, false, err
	}
	// The existing writer check holds the epoch lease and applies current
	// policy before this read. A ready epoch only avoids re-certification
	// after the retained receipt days have all been checked.
	var ready bool
	if err = tx.QueryRow(ctx, `SELECT phase='ready' FROM public.health_provider_epochs WHERE organization_id=$1`, org).Scan(&ready); err != nil {
		return time.Time{}, false, err
	}
	return time.Time{}, ready, pgx.ErrNoRows
}

// Publication, generation repair and all retained receipt days must be covered
// before the epoch can first become ready. Later reads still need a bounded
// dirty/clock overlay; readiness alone never freezes time or concurrent ingestion.
func certifyHealthProviderCoverage(ctx context.Context, pool *pgxpool.Pool, org string) (bool, error) {
	if !readmodelUUIDPattern.MatchString(org) {
		return false, errors.New("invalid provider coverage organization")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := beginReadmodelWork(ctx, pool, org)
	if err != nil {
		return false, err
	}
	defer rollbackReadmodelWork(tx)
	active, err := requireHealthProviderObservationWriters(ctx, tx, org)
	if err != nil {
		return false, err
	}
	if !active {
		return false, errors.New("provider coverage protocol unavailable")
	}
	if err = requireReadmodelHealthProducer(ctx, tx); err != nil {
		return false, err
	}
	// Fence source producers while checking their queue and publishing readiness.
	// This is TRY-only and brief; no waiting while owning the cache publisher lease.
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.detector_health IN SHARE MODE NOWAIT`); err != nil {
		return false, err
	}
	var day time.Time
	err = tx.QueryRow(ctx, healthProviderBackfillDaysSQL, org).Scan(&day)
	if err == nil {
		return false, tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	var ready bool
	if err = tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.health_projection_work WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_work WHERE organization_id=$1 AND family='health')
 AND NOT EXISTS(SELECT 1 FROM public.health_provider_observations WHERE organization_id=$1
 AND generation<(SELECT generation FROM public.health_provider_epochs WHERE organization_id=$1))`, org).Scan(&ready); err != nil {
		return false, err
	}
	if !ready {
		return false, tx.Commit(ctx)
	}
	if _, err = tx.Exec(ctx, `UPDATE public.health_provider_epochs SET phase='ready',updated_at=statement_timestamp()
 WHERE organization_id=$1 AND phase='building'`, org); err != nil {
		return false, err
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}
