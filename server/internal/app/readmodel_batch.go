package app

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type readmodelQueue uint8

const (
	mainReadmodelQueue readmodelQueue = iota
	shadowOverviewReadmodelQueue
	discoveryCurrentReadmodelQueue
)

func (queue readmodelQueue) relation() (string, error) {
	switch queue {
	case mainReadmodelQueue:
		return "public.readmodel_work", nil
	case shadowOverviewReadmodelQueue:
		return "public.readmodel_shadow_overview_work", nil
	case discoveryCurrentReadmodelQueue:
		return "public.readmodel_discovery_current_work", nil
	default:
		return "", errors.New("unsupported readmodel work queue")
	}
}

type readmodelBatchPass struct {
	Claimed, Published, Deferred int
	QueuedAt                     time.Time
}

type readmodelClaim struct {
	Bucket         readmodelBucket
	QueuedAt       time.Time
	ClosedPresence bool
}

func processReadmodelBatch(ctx context.Context, pool *pgxpool.Pool, org string, limit int, publish func(context.Context, pgx.Tx, []readmodelBucket) error) (readmodelBatchPass, error) {
	return processReadmodelBatchCoalesced(ctx, pool, org, limit, 0, publish)
}

func processReadmodelBatchCoalesced(ctx context.Context, pool *pgxpool.Pool, org string, limit, coalesceMillis int, publish func(context.Context, pgx.Tx, []readmodelBucket) error) (readmodelBatchPass, error) {
	return processReadmodelBatchCoordinated(ctx, pool, org, limit, coalesceMillis, false, publish)
}

func processReadmodelBatchCoordinated(ctx context.Context, pool *pgxpool.Pool, org string, limit, coalesceMillis int, globalConversations bool, publish func(context.Context, pgx.Tx, []readmodelBucket) error) (readmodelBatchPass, error) {
	return processReadmodelBatchSelected(ctx, pool, org, limit, coalesceMillis, globalConversations, "", publish)
}

func processReadmodelBatchSelected(ctx context.Context, pool *pgxpool.Pool, org string, limit, coalesceMillis int, globalConversations bool, family string, publish func(context.Context, pgx.Tx, []readmodelBucket) error) (readmodelBatchPass, error) {
	return processReadmodelBatchQueue(ctx, pool, org, limit, coalesceMillis, globalConversations, family, mainReadmodelQueue, publish)
}

func processReadmodelBatchQueue(ctx context.Context, pool *pgxpool.Pool, org string, limit, coalesceMillis int, globalConversations bool, family string, queue readmodelQueue, publish func(context.Context, pgx.Tx, []readmodelBucket) error) (readmodelBatchPass, error) {
	var result readmodelBatchPass
	queueTable, queueErr := queue.relation()
	if queueErr != nil {
		return result, queueErr
	}
	if queue == discoveryCurrentReadmodelQueue && (globalConversations || family != "discovery") {
		return result, errors.New("invalid current discovery queue consumer")
	}
	if queue == shadowOverviewReadmodelQueue && (globalConversations || family != "shadow") {
		return result, errors.New("invalid shadow overview queue consumer")
	}
	if !readmodelUUIDPattern.MatchString(org) || limit < 1 || limit > 64 || coalesceMillis < 0 || coalesceMillis > 250 || publish == nil {
		return result, errors.New("invalid readmodel batch")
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
	if queue == shadowOverviewReadmodelQueue {
		// Check the overview protocol on the publisher's connection before claiming work.
		installed, err := shadowOverviewInstalled(ctx, tx)
		if err != nil || !installed {
			return result, err
		}
	}
	claims, err := claimReadmodelBatchQueue(ctx, tx, org, limit, coalesceMillis, globalConversations, family, queue)
	if err != nil || len(claims) == 0 {
		return result, err
	}
	// Legacy presence publishers invalidate one shared history epoch per tenant.
	// Let a competing closed-day batch return its claims before doing rollup work.
	if queue == mainReadmodelQueue && family == "" && !globalConversations && slices.ContainsFunc(claims, func(claim readmodelClaim) bool { return claim.ClosedPresence }) {
		var acquired bool
		err := tx.QueryRow(ctx, `SELECT pg_catalog.pg_try_advisory_xact_lock(
 pg_catalog.hashtextextended('milvago/presence-history-publisher/' || $1::uuid::text,0))
 WHERE current_setting('milvago.organization_id',true)=$1::uuid::text`, org).Scan(&acquired)
		if err != nil || !acquired {
			return result, err
		}
	}
	result.Claimed = len(claims)
	buckets := make([]readmodelBucket, 0, len(claims))
	devices := make([]string, 0, len(claims))
	scoped := make([]bool, 0, len(claims))
	families := make([]string, 0, len(claims))
	starts := make([]time.Time, 0, len(claims))
	for _, claim := range claims {
		b := claim.Bucket
		buckets = append(buckets, b)
		devices = append(devices, b.DeviceID)
		scoped = append(scoped, b.DeviceScoped)
		families = append(families, b.Family)
		starts = append(starts, b.Start)
		if result.QueuedAt.IsZero() || claim.QueuedAt.Before(result.QueuedAt) {
			result.QueuedAt = claim.QueuedAt
		}
	}
	key := []any{org, devices, scoped, families, starts}
	if _, err = tx.Exec(ctx, `SAVEPOINT readmodel_publish`); err != nil {
		return result, err
	}
	if _, err = tx.Exec(ctx, `SET LOCAL plan_cache_mode=force_custom_plan`); err != nil {
		return result, err
	}
	if err = publish(ctx, tx, buckets); err != nil {
		if _, recoveryErr := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT readmodel_publish; RELEASE SAVEPOINT readmodel_publish`); recoveryErr != nil {
			return result, errors.Join(err, recoveryErr)
		}
		// Failed batches retry as individual buckets. One problematic bucket
		// therefore cannot repeatedly poison its healthy batch companions.
		_, recoveryErr := tx.Exec(ctx, `UPDATE `+queueTable+` w
 SET available_at=clock_timestamp()+make_interval(secs=>least(60,1<<least(w.attempts,6))),attempts=least(16,w.attempts+1)
 FROM unnest($2::uuid[],$3::boolean[],$4::text[],$5::timestamptz[]) k(device,scoped,family,start)
 WHERE w.organization_id=$1 AND w.device_id=k.device AND w.device_scoped=k.scoped AND w.family=k.family AND w.bucket_start=k.start`, key...)
		if recoveryErr != nil {
			return result, errors.Join(err, recoveryErr)
		}
		if recoveryErr = tx.Commit(ctx); recoveryErr != nil {
			return result, errors.Join(err, recoveryErr)
		}
		result.Deferred = len(claims)
		return result, err
	}
	if _, err = tx.Exec(ctx, `SET LOCAL plan_cache_mode=auto`); err != nil {
		return result, err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM `+queueTable+` w
 USING unnest($2::uuid[],$3::boolean[],$4::text[],$5::timestamptz[]) k(device,scoped,family,start)
 WHERE w.organization_id=$1 AND w.device_id=k.device AND w.device_scoped=k.scoped AND w.family=k.family AND w.bucket_start=k.start`, key...)
	if err != nil {
		return result, err
	}
	if tag.RowsAffected() != int64(len(claims)) {
		return result, errors.New("readmodel batch lost its markers")
	}
	if err = tx.Commit(ctx); err != nil {
		return result, err
	}
	result.Published = len(claims)
	return result, nil
}

func claimReadmodelBatch(ctx context.Context, tx pgx.Tx, org string, limit int) ([]readmodelClaim, error) {
	return claimReadmodelBatchCoalesced(ctx, tx, org, limit, 0)
}

func claimReadmodelBatchCoalesced(ctx context.Context, tx pgx.Tx, org string, limit, coalesceMillis int) ([]readmodelClaim, error) {
	return claimReadmodelBatchCoordinated(ctx, tx, org, limit, coalesceMillis, false)
}

func claimReadmodelBatchCoordinated(ctx context.Context, tx pgx.Tx, org string, limit, coalesceMillis int, globalConversations bool) ([]readmodelClaim, error) {
	return claimReadmodelBatchFamily(ctx, tx, org, limit, coalesceMillis, globalConversations, "")
}

func claimReadmodelBatchFamily(ctx context.Context, tx pgx.Tx, org string, limit, coalesceMillis int, globalConversations bool, family string) ([]readmodelClaim, error) {
	return claimReadmodelBatchQueue(ctx, tx, org, limit, coalesceMillis, globalConversations, family, mainReadmodelQueue)
}

func claimReadmodelBatchQueue(ctx context.Context, tx pgx.Tx, org string, limit, coalesceMillis int, globalConversations bool, family string, queue readmodelQueue) ([]readmodelClaim, error) {
	queueTable, queueErr := queue.relation()
	if queueErr != nil {
		return nil, queueErr
	}
	if queue == discoveryCurrentReadmodelQueue && (globalConversations || family != "discovery") {
		return nil, errors.New("invalid current discovery queue consumer")
	}
	if queue == shadowOverviewReadmodelQueue && (globalConversations || family != "shadow") {
		return nil, errors.New("invalid shadow overview queue consumer")
	}
	if (family != "" && family != "health" && family != "legacy" && family != "content" && !(queue == shadowOverviewReadmodelQueue && family == "shadow") && !(queue == discoveryCurrentReadmodelQueue && family == "discovery")) || (globalConversations && family != "") {
		return nil, errors.New("unsupported readmodel consumer family")
	}
	type candidate struct {
		Bucket    readmodelBucket
		Attempts  int
		OldEnough bool
	}
	predicate := ""
	if globalConversations {
		predicate = " AND family='shadow' AND device_scoped"
	} else if family == "health" {
		predicate = " AND family='health' AND device_scoped"
	} else if family == "discovery" {
		predicate = " AND family='discovery' AND device_scoped"
	} else if family == "shadow" {
		predicate = " AND family='shadow' AND device_scoped"
	} else if family == "content" {
		predicate = " AND family='content' AND device_scoped"
	} else if family == "legacy" {
		predicate = " AND family='legacy' AND device_scoped"
	}
	rows, err := tx.Query(ctx, `SELECT device_id::text,device_scoped,family,bucket_start,attempts,
 (queued_at>statement_timestamp() OR queued_at<=statement_timestamp()-$3::integer*interval '1 millisecond') FROM `+queueTable+`
 WHERE organization_id=$1 AND available_at<=statement_timestamp()`+predicate+`
 ORDER BY available_at,queued_at,device_id,device_scoped,family,bucket_start LIMIT $2`, org, min(128, max(16, limit*2)), coalesceMillis)
	if err != nil {
		return nil, err
	}
	candidates, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (candidate, error) {
		c := candidate{Bucket: readmodelBucket{OrganizationID: org}}
		err := row.Scan(&c.Bucket.DeviceID, &c.Bucket.DeviceScoped, &c.Bucket.Family, &c.Bucket.Start, &c.Attempts, &c.OldEnough)
		return c, err
	})
	if err != nil || len(candidates) == 0 {
		return nil, err
	}
	if globalConversations || family != "" {
		// Keep source publication and its error boundary to one UTC day. Filter
		// only this bounded candidate prefix rather than scanning the backlog for
		// enough matching days or creating a writing child transaction per day.
		day := candidates[0].Bucket.Start.UTC().Truncate(24 * time.Hour)
		selected := candidates[:0]
		for _, candidate := range candidates {
			if candidate.Bucket.Start.UTC().Truncate(24 * time.Hour).Equal(day) {
				selected = append(selected, candidate)
			}
		}
		candidates = selected
	}
	// Accumulate a useful batch without holding device/marker locks or sleeping
	// on a connection. Full batches and older durable work run immediately. The
	// age uses the database clock and is never reset by producer coalescence.
	if coalesceMillis > 0 && len(candidates) < limit {
		oldEnough := false
		for _, candidate := range candidates {
			oldEnough = oldEnough || candidate.OldEnough
		}
		if !oldEnough {
			return nil, nil
		}
	}
	if globalConversations {
		var acquired bool
		if err := tx.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, org).Scan(&acquired); err != nil {
			return nil, err
		}
		if !acquired {
			return nil, nil
		}
	}
	deviceIDs := []string{}
	for _, c := range candidates {
		if c.Bucket.DeviceScoped {
			deviceIDs = append(deviceIDs, c.Bucket.DeviceID)
		}
	}
	slices.Sort(deviceIDs)
	deviceIDs = slices.Compact(deviceIDs)
	present := map[string]bool{}
	if len(deviceIDs) > 0 {
		rows, err = tx.Query(ctx, `SELECT id::text FROM public.readmodel_lock_devices($1,$2::uuid[],true) AS d(id)`, org, deviceIDs)
		if err != nil {
			return nil, err
		}
		live, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, err
		}
		if globalConversations && len(live) > 0 {
			// Native device pins are ordered by ID. Restore the queue priority
			// before choosing the bounded set of advisory device locks.
			eligible := make(map[string]bool, len(live))
			for _, id := range live {
				eligible[id] = true
			}
			ordered := live[:0]
			for _, c := range candidates {
				id := c.Bucket.DeviceID
				if eligible[id] {
					ordered = append(ordered, id)
					delete(eligible, id)
				}
			}
			rows, err = tx.Query(ctx, `SELECT id::text FROM public.try_conversation_global_devices($1,$2::uuid[],$3) d(id)`, org, ordered, min(limit, 64))
			if err != nil {
				return nil, err
			}
			live, err = pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return nil, err
			}
		}
		for _, id := range live {
			present[id] = true
		}
	}
	devices, families := []string{}, []string{}
	scoped := []bool{}
	starts := []time.Time{}
	retryOnly := false
	for _, c := range candidates {
		b := c.Bucket
		if b.DeviceScoped && !present[b.DeviceID] {
			continue
		}
		if c.Attempts > 0 {
			if len(devices) > 0 {
				continue
			}
			limit = 1
			retryOnly = true
		}
		devices = append(devices, b.DeviceID)
		families = append(families, b.Family)
		scoped = append(scoped, b.DeviceScoped)
		starts = append(starts, b.Start)
		if c.Attempts > 0 {
			break
		}
	}
	if len(devices) == 0 {
		return nil, nil
	}
	// Each lateral lookup is an exact hash-partition/primary-key probe. OFFSET
	// prevents flattening into a scan of the entire retained migration backlog.
	rows, err = tx.Query(ctx, `SELECT locked.device_id::text,locked.device_scoped,locked.family,locked.bucket_start,locked.queued_at,locked.dirty_models,
 locked.device_scoped AND locked.family='shadow' AND (locked.dirty_models&1)<>0
 AND locked.bucket_start>=date_trunc('day',statement_timestamp(),'UTC')-interval '720 hours'
 AND locked.bucket_start<date_trunc('day',statement_timestamp(),'UTC')
 FROM unnest($2::uuid[],$3::boolean[],$4::text[],$5::timestamptz[]) k(device,scoped,family,start)
 CROSS JOIN LATERAL (SELECT w.device_id,w.device_scoped,w.family,w.bucket_start,w.queued_at,w.dirty_models FROM `+queueTable+` w
 WHERE w.organization_id=$1 AND w.device_id=k.device AND w.device_scoped=k.scoped AND w.family=k.family AND w.bucket_start=k.start
 AND w.available_at<=statement_timestamp() AND (($7::boolean AND w.attempts>0) OR (NOT $7::boolean AND w.attempts=0))
 OFFSET 0 FOR UPDATE SKIP LOCKED) locked LIMIT $6`, org, devices, scoped, families, starts, limit, retryOnly)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (readmodelClaim, error) {
		claim := readmodelClaim{Bucket: readmodelBucket{OrganizationID: org, ModelsKnown: true}}
		err := row.Scan(&claim.Bucket.DeviceID, &claim.Bucket.DeviceScoped, &claim.Bucket.Family, &claim.Bucket.Start, &claim.QueuedAt, &claim.Bucket.DirtyModels, &claim.ClosedPresence)
		return claim, err
	})
}
