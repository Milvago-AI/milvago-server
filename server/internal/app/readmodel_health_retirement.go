package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

func healthProjectionRetirementInstalled(ctx context.Context, tx pgx.Tx) (bool, error) {
	var reports, backfills, providers bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.health_projection_work') IS NOT NULL,
 to_regclass('public.health_projection_backfills') IS NOT NULL,
 to_regclass('public.health_provider_observations') IS NOT NULL`).Scan(&reports, &backfills, &providers); err != nil {
		return false, err
	}
	if reports != backfills || reports != providers {
		return false, errors.New("health retirement protocol is incomplete")
	}
	return reports, nil
}

// The native namespace fence pins all source writers/backfill enumerators before
// this final read. No cleanup mutation belongs inside that exclusive transition.
func healthProjectionRetirementReady(ctx context.Context, tx pgx.Tx, org string, from, to time.Time) (bool, error) {
	installed, err := healthProjectionRetirementInstalled(ctx, tx)
	if err != nil || !installed {
		return !installed, err
	}
	if ready, err := healthProviderBackfillRetirementReady(ctx, tx, org, from, to); err != nil || !ready {
		return ready, err
	}
	var ready bool
	err = tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.health_projection_work WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$3)
	 AND NOT EXISTS(SELECT 1 FROM public.health_projection_backfills WHERE organization_id=$1 AND day>=($2::timestamptz AT TIME ZONE 'UTC')::date AND day<($3::timestamptz AT TIME ZONE 'UTC')::date)
 AND NOT EXISTS(SELECT 1 FROM public.health_provider_observations WHERE organization_id=$1 AND received_at>=$2 AND received_at<$3)`, org, from, to).Scan(&ready)
	return ready, err
}

// One hour is drained in a transaction: at most4,999 report keys and its marker,
// or one daily checkpoint. Cursor -> hour -> report matches the backfill order.
// The caller commits every nonempty batch before attempting physical DDL.
func retireHealthProjectionRange(ctx context.Context, tx pgx.Tx, org string, from, to time.Time) (ready bool, removed int64, resultErr error) {
	installed, err := healthProjectionRetirementInstalled(ctx, tx)
	if err != nil || !installed {
		return !installed, 0, err
	}
	if !from.Equal(from.UTC().Truncate(24*time.Hour)) || !to.Equal(from.AddDate(0, 0, 1)) {
		return false, 0, errors.New("health retirement requires one UTC day")
	}
	if err = requireReadmodelHealthProducer(ctx, tx); err != nil {
		return false, 0, err
	}
	active, err := requireHealthProviderObservationWriters(ctx, tx, org)
	if err != nil {
		return false, 0, err
	}
	providerMaximum := 5000
	if active {
		providerMaximum = 500
	}
	if removed, ready, err := retireHealthProviderBackfill(ctx, tx, org, from, to); err != nil || !ready {
		return false, removed, err
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.health_projection_work,public.health_projection_backfills,public.health_provider_observations IN ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return false, 0, err
	}
	var unsafe bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f' AND confrelid IN('public.health_projection_work'::regclass,'public.health_projection_backfills'::regclass))
 OR EXISTS(SELECT 1 FROM pg_trigger WHERE NOT tgisinternal AND tgrelid IN('public.health_projection_work'::regclass,'public.health_projection_backfills'::regclass))`).Scan(&unsafe); err != nil {
		return false, 0, err
	}
	if unsafe {
		return false, 0, errors.New("health retirement has unsupported dependent artifacts")
	}
	var pinned time.Time
	err = tx.QueryRow(ctx, `SELECT day FROM public.health_projection_backfills WHERE organization_id=$1 AND day=$2 FOR UPDATE SKIP LOCKED`, org, from).Scan(&pinned)
	if errors.Is(err, pgx.ErrNoRows) {
		var busy bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.health_projection_backfills WHERE organization_id=$1 AND day=$2)`, org, from).Scan(&busy); err != nil {
			return false, 0, err
		}
		if busy {
			return false, 0, nil
		}
	} else if err != nil {
		return false, 0, err
	}
	// Commit provider roots before taking an hour lock. A publisher owns the
	// hour before these rows; holding them while waiting for its hour would invert
	// that order. Busy rows stay visible to the final namespace readiness check.
	providerTag, err := tx.Exec(ctx, `WITH candidates AS MATERIALIZED(
 SELECT device_id,report_id,received_at,provider FROM public.health_provider_observations
 WHERE organization_id=$1 AND received_at>=$2 AND received_at<$3
 ORDER BY received_at,device_id,report_id,provider LIMIT $4), parents AS MATERIALIZED(
 SELECT count(*) n FROM public.readmodel_lock_devices($1,ARRAY(SELECT DISTINCT device_id FROM candidates ORDER BY device_id),false)
 WHERE $5::boolean), page AS MATERIALIZED(
 SELECT c.device_id,c.report_id,c.received_at,c.provider FROM candidates p JOIN public.health_provider_observations c
 ON c.organization_id=$1 AND c.device_id=p.device_id AND c.report_id=p.report_id AND c.received_at=p.received_at AND c.provider=p.provider
 WHERE NOT $5::boolean OR (SELECT n FROM parents)=(SELECT count(DISTINCT device_id) FROM candidates)
 ORDER BY c.device_id,c.report_id,c.received_at,c.provider FOR UPDATE OF c SKIP LOCKED)
 DELETE FROM public.health_provider_observations c USING page p WHERE c.organization_id=$1
 AND c.device_id=p.device_id AND c.report_id=p.report_id AND c.received_at=p.received_at AND c.provider=p.provider`, org, from, to, providerMaximum, active)
	if err != nil {
		return false, 0, err
	}
	if removed := providerTag.RowsAffected(); removed > 0 {
		if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details)
 VALUES($1,'system','retention.purge','organization',jsonb_build_object('health_provider_observations',$2::bigint))`, org, removed); err != nil {
			return false, 0, err
		}
		return false, removed, nil
	}
	var providerPending bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.health_provider_observations WHERE organization_id=$1 AND received_at>=$2 AND received_at<$3)`, org, from, to).Scan(&providerPending); err != nil || providerPending {
		return false, 0, err
	}
	var device string
	var bucket time.Time
	err = tx.QueryRow(ctx, `SELECT device_id::text,bucket_start FROM public.readmodel_work
 WHERE organization_id=$1 AND family='health' AND device_scoped AND bucket_start>=$2 AND bucket_start<$3
 ORDER BY bucket_start,device_id LIMIT 1 FOR UPDATE SKIP LOCKED`, org, from, to).Scan(&device, &bucket)
	var reports, markers, checkpoints int64
	if err == nil {
		tag, err := tx.Exec(ctx, `WITH page AS MATERIALIZED (
 SELECT report_id,received_at FROM public.health_projection_work WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3
 ORDER BY received_at,report_id LIMIT 4999 FOR UPDATE SKIP LOCKED)
 DELETE FROM public.health_projection_work w USING page p WHERE w.organization_id=$1 AND w.device_id=$2 AND w.report_id=p.report_id AND w.received_at=p.received_at`, org, device, bucket)
		if err != nil {
			return false, 0, err
		}
		reports = tag.RowsAffected()
		var pending bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.health_projection_work WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3)`, org, device, bucket).Scan(&pending); err != nil {
			return false, 0, err
		}
		if !pending {
			tag, err = tx.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1 AND device_id=$2 AND device_scoped AND family='health' AND bucket_start=$3`, org, device, bucket)
			if err != nil {
				return false, 0, err
			}
			markers = tag.RowsAffected()
			if markers != 1 {
				return false, 0, errors.New("health retirement lost its hour marker")
			}
		}
	} else if errors.Is(err, pgx.ErrNoRows) {
		var pending, orphan bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_work WHERE organization_id=$1 AND family='health' AND bucket_start>=$2 AND bucket_start<$3),
 EXISTS(SELECT 1 FROM public.health_projection_work WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$3)`, org, from, to).Scan(&pending, &orphan); err != nil {
			return false, 0, err
		}
		if pending {
			return false, 0, nil
		}
		if orphan {
			return false, 0, errors.New("health retirement found report work without its hour marker")
		}
		tag, err := tx.Exec(ctx, `DELETE FROM public.health_projection_backfills WHERE organization_id=$1 AND day=$2`, org, from)
		if err != nil {
			return false, 0, err
		}
		checkpoints = tag.RowsAffected()
		ready = true
	} else {
		return false, 0, err
	}
	removed = reports + markers + checkpoints
	if removed > 0 {
		if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details)
 VALUES($1,'system','retention.purge','organization',jsonb_build_object('health_report_work',$2::bigint,'readmodel_work',$3::bigint,'health_backfills',$4::bigint))`, org, reports, markers, checkpoints); err != nil {
			return false, 0, err
		}
	}
	return ready, removed, nil
}
