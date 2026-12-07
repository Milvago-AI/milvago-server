package app

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Database keys include historical UUIDs and the real zero-UUID device. The
// stricter wire UUID-version validator must not make stored work unprocessable.
var readmodelUUIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type readmodelBucket struct {
	OrganizationID string
	DeviceID       string
	DeviceScoped   bool
	Family         string
	Start          time.Time
	DirtyModels    int16 `db:"-"`
	ModelsKnown    bool  `db:"-"`
}

type readmodelPass struct {
	Claimed   bool
	Published bool
	Deferred  bool
	Family    string
	QueuedAt  time.Time
}

// One transaction owns one bucket through publication and acknowledgement.
// Producers pin the same marker until their facts commit; SKIP LOCKED therefore
// never reconstructs a source snapshot predating an in-flight producer.
func processReadmodelBucket(ctx context.Context, pool *pgxpool.Pool, org string, publish func(context.Context, pgx.Tx, readmodelBucket) error) (readmodelPass, error) {
	var result readmodelPass
	if !readmodelUUIDPattern.MatchString(org) || publish == nil {
		return result, errors.New("invalid readmodel worker input")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := beginReadmodelWork(ctx, pool, org)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	defer rollbackReadmodelWork(tx)
	var present int
	rows, err := tx.Query(ctx, `SELECT organization_id::text,device_id::text,device_scoped,family,bucket_start
 FROM public.readmodel_work WHERE organization_id=$1 AND available_at<=statement_timestamp()
 ORDER BY available_at,queued_at,device_id,device_scoped,family,bucket_start
 LIMIT 16`, org)
	if err != nil {
		return result, err
	}
	candidates, err := pgx.CollectRows(rows, pgx.RowToStructByPos[readmodelBucket])
	if err != nil {
		return result, err
	}
	var bucket readmodelBucket
	var key []any
	for _, candidate := range candidates {
		if candidate.DeviceScoped {
			err = tx.QueryRow(ctx, `SELECT 1 FROM public.readmodel_lock_devices($1,ARRAY[$2::uuid],true)`, org, candidate.DeviceID).Scan(&present)
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				return result, err
			}
		}
		key = []any{org, candidate.DeviceID, candidate.DeviceScoped, candidate.Family, candidate.Start}
		err = tx.QueryRow(ctx, `SELECT queued_at,dirty_models FROM public.readmodel_work
 WHERE organization_id=$1 AND device_id=$2 AND device_scoped=$3 AND family=$4 AND bucket_start=$5
 AND available_at<=statement_timestamp() FOR UPDATE SKIP LOCKED`, key...).Scan(&result.QueuedAt, &candidate.DirtyModels)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return result, err
		}
		bucket = candidate
		bucket.ModelsKnown = true
		result.Claimed, result.Family = true, bucket.Family
		break
	}
	if !result.Claimed {
		return result, nil
	}
	if _, err = tx.Exec(ctx, `SAVEPOINT readmodel_publish`); err != nil {
		return result, err
	}
	if _, err = tx.Exec(ctx, `SET LOCAL plan_cache_mode=force_custom_plan`); err != nil {
		return result, err
	}
	if err = publish(ctx, tx, bucket); err != nil {
		// Roll back partial derived writes, including SQL errors that aborted the
		// subtransaction. Keep the pre-savepoint marker lock while scheduling retry,
		// so neither another worker nor a producer can lose this invalidation.
		if _, recoveryErr := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT readmodel_publish; RELEASE SAVEPOINT readmodel_publish`); recoveryErr != nil {
			return result, errors.Join(err, recoveryErr)
		}
		_, recoveryErr := tx.Exec(ctx, `UPDATE public.readmodel_work
 SET available_at=clock_timestamp()+make_interval(secs=>least(60,1<<least(attempts,6))),attempts=least(16,attempts+1)
 WHERE organization_id=$1 AND device_id=$2 AND device_scoped=$3 AND family=$4 AND bucket_start=$5`, key...)
		if recoveryErr != nil {
			return result, errors.Join(err, recoveryErr)
		}
		if recoveryErr = tx.Commit(ctx); recoveryErr != nil {
			return result, errors.Join(err, recoveryErr)
		}
		result.Deferred = true
		return result, err
	}
	if _, err = tx.Exec(ctx, `SET LOCAL plan_cache_mode=auto`); err != nil {
		return result, err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM public.readmodel_work
 WHERE organization_id=$1 AND device_id=$2 AND device_scoped=$3 AND family=$4 AND bucket_start=$5`, key...)
	if err != nil {
		return result, err
	}
	if tag.RowsAffected() != 1 {
		return result, errors.New("readmodel publication lost its marker")
	}
	if err = tx.Commit(ctx); err != nil {
		return result, err
	}
	result.Published = true
	return result, nil
}

func rollbackReadmodelWork(tx pgx.Tx) {
	cleanup, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	_ = tx.Rollback(cleanup)
}

func beginReadmodelWork(ctx context.Context, pool *pgxpool.Pool, org string) (pgx.Tx, error) {
	tx, err := tenantTx(ctx, pool, org)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (pgx.Tx, error) {
		rollbackReadmodelWork(tx)
		return nil, err
	}
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return fail(err)
	}
	if err = sharedBarrier(ctx, tx, org, true); err != nil {
		return fail(err)
	}
	// Settings changes append audit facts after locking their row. Derived rows
	// also reference the tenant. Acquire both before any family marker.
	var present int
	if err = tx.QueryRow(ctx, `SELECT 1 FROM public.readmodel_lock_parents($1)`, org).Scan(&present); err != nil {
		return fail(err)
	}
	// Queue and model keys use a fixed sixteen-way hash layout. Their cached
	// plans stay small. Temporal source reads happen only inside the publication
	// guard, which restores custom plans before the publisher runs.
	if _, err = tx.Exec(ctx, `SET LOCAL plan_cache_mode=auto`); err != nil {
		return fail(err)
	}
	return tx, nil
}
