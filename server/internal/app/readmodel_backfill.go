package app

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type readmodelBackfillPass struct {
	Roots     int
	Queued    int64
	Completed bool
}

func presenceDeviceHoursQuery(cursorSet bool) string {
	return readmodelDeviceHoursQuery(cursorSet, true)
}

func readmodelDeviceHoursQuery(cursorSet, presenceOnly bool) string {
	after := ""
	if cursorSet {
		after = ` AND d.id>$5::uuid`
	}
	predicate := ""
	if presenceOnly {
		predicate = " AND e.detector='presence'"
	}
	return `WITH selected AS MATERIALIZED (
 SELECT d.id FROM public.devices d WHERE d.organization_id=$1` + after + ` ORDER BY d.id LIMIT $4
 ), hours AS MATERIALIZED (
 SELECT e.device_id,date_trunc('hour',e.occurred_at,'UTC') bucket FROM public.shadow_events e
 WHERE e.organization_id=$1 AND e.device_id=ANY(ARRAY(SELECT id FROM selected))
 AND e.occurred_at>=$2 AND e.occurred_at<$3` + predicate + `
 GROUP BY e.device_id,date_trunc('hour',e.occurred_at,'UTC')
 ) SELECT d.id::text,h.bucket FROM selected d LEFT JOIN hours h ON h.device_id=d.id ORDER BY d.id,h.bucket`
}

// Enumerate at most 500 devices and their distinct UTC hours, rather than one
// cursor step per fact. A single set lookup avoids repeating a whole-day scan
// for every device when a newly populated partition still has empty statistics.
// At most 24 hour keys per device can reach the bounded publication queue.
func presenceBackfillBatch(ctx context.Context, pool *pgxpool.Pool, org string, day time.Time, limit int) (readmodelBackfillPass, error) {
	return shadowBackfillBatch(ctx, pool, org, day, limit, "presence_v2")
}

func conversationBackfillBatch(ctx context.Context, pool *pgxpool.Pool, org string, day time.Time, limit int) (readmodelBackfillPass, error) {
	return shadowBackfillBatch(ctx, pool, org, day, limit, "conversation_corr_v1")
}

func shadowBackfillBatch(ctx context.Context, pool *pgxpool.Pool, org string, day time.Time, limit int, model string) (readmodelBackfillPass, error) {
	var result readmodelBackfillPass
	// These SQL fragments are closed constants, never caller-provided identifiers.
	// Correlation coverage enumerates all shadow hours: the worker needs no
	// permission to inspect opaque conversation or correlation identifiers.
	modelSQL, sourcePredicate := "", ""
	expectedEnumeration, enumerationSQL := "device_hours_v1", "'device_hours_v1'"
	switch model {
	case "presence_v2":
		modelSQL, sourcePredicate = "'presence_v2'", " AND detector='presence'"
	case "conversation_corr_v1":
		modelSQL = "'conversation_corr_v1'"
		expectedEnumeration, enumerationSQL = "device_hours_routes_v1", "'device_hours_routes_v1'"
	case "conversation_global_v3":
		modelSQL = "'conversation_global_v3'"
		expectedEnumeration, enumerationSQL = "device_hours_routes_v1", "'device_hours_routes_v1'"
	default:
		return result, errors.New("unsupported shadow coverage model")
	}
	if !readmodelUUIDPattern.MatchString(org) || day.IsZero() || !day.Equal(day.UTC().Truncate(24*time.Hour)) || limit < 1 || limit > 500 {
		return result, errors.New("invalid presence backfill batch")
	}
	globalConversations := model == "conversation_global_v3"
	if globalConversations && limit > 64 {
		return result, errors.New("global conversation backfill exceeds device coordinator bound")
	}
	day = day.UTC()
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := tenantTx(ctx, pool, org)
	if err != nil {
		return result, err
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return result, err
	}
	if err = sharedBarrier(ctx, tx, org, true); err != nil {
		return result, err
	}
	if globalConversations {
		var present int
		if err = tx.QueryRow(ctx, `SELECT 1 FROM public.readmodel_lock_parents($1)`, org).Scan(&present); err != nil {
			return result, err
		}
		var acquired bool
		if err = tx.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, org).Scan(&acquired); err != nil {
			return result, err
		}
		if !acquired {
			return result, nil
		}
	}
	var now time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return result, err
	}
	today := now.UTC().Truncate(24 * time.Hour)
	floor := today.AddDate(0, 0, -maxDataRetentionDays)
	ceiling := today.AddDate(0, 0, 2)
	if globalConversations {
		if err = tx.QueryRow(ctx, `SELECT covered_from,covered_to FROM public.conversation_global_source_bounds($1)`, org).Scan(&floor, &ceiling); err != nil {
			return result, err
		}
	}
	if day.Before(floor) || !day.Before(ceiling) {
		return result, errors.New("presence backfill day is outside the admission horizon")
	}
	if model == "conversation_corr_v1" || globalConversations {
		// One all-shadow cursor covers presence as well as conversation keys.
		// Pin its legacy checkpoint before any queue lock so an older targeted
		// maintenance call cannot form a checkpoint/queue lock inversion.
		if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_backfills(organization_id,model,day,enumeration)
 VALUES($1,'presence_v2',$2,'device_hours_v1') ON CONFLICT DO NOTHING`, org, day); err != nil {
			return result, err
		}
		var pinned time.Time
		if err = tx.QueryRow(ctx, `SELECT day FROM public.readmodel_backfills
 WHERE organization_id=$1 AND model='presence_v2' AND day=$2 FOR UPDATE`, org, day).Scan(&pinned); err != nil {
			return result, err
		}
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_backfills(organization_id,model,day,enumeration)
 VALUES($1,`+modelSQL+`,$2,`+enumerationSQL+`) ON CONFLICT DO NOTHING`, org, day); err != nil {
		return result, err
	}
	var cursorSet bool
	var device, event, enumeration string
	if err = tx.QueryRow(ctx, `SELECT cursor_set,device_id::text,event_id::text,completed,enumeration FROM public.readmodel_backfills
 WHERE organization_id=$1 AND model=`+modelSQL+` AND day=$2 FOR UPDATE`, org, day).Scan(&cursorSet, &device, &event, &result.Completed, &enumeration); err != nil {
		return result, err
	}
	if result.Completed && enumeration == expectedEnumeration {
		// A completed global census also repairs installations that predate the
		// coupled presence checkpoint, without re-enumerating retained facts.
		return result, commitShadowBackfill(ctx, tx, org, day, model, true)
	}
	if (expectedEnumeration == "device_hours_routes_v1" && (enumeration == "device_hours_v1" || enumeration == "device_hours_v2")) || enumeration == "events_v1" || (enumeration == "device_hours_v1" && expectedEnumeration == "device_hours_v2") || (globalConversations && (enumeration == "device_hours_v1" || enumeration == "device_hours_v2" || enumeration == "device_hours_v3")) {
		// An old event cursor might split one device's hours, including UUID zero.
		// Restart its still-incomplete day instead of interpreting it as a device cursor.
		cursorSet = false
		result.Completed = false
	} else if enumeration != expectedEnumeration {
		return result, errors.New("unsupported presence cursor enumeration")
	}
	var sourcePresent bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.shadow_events
 WHERE organization_id=$1`+sourcePredicate+` AND occurred_at>=$2 AND occurred_at<$3)`, org, day, day.AddDate(0, 0, 1)).Scan(&sourcePresent); err != nil {
		return result, err
	}
	if !sourcePresent {
		// The producer was installed before coverage started. A source writer
		// committing after this probe leaves its durable dirty marker, even if
		// it commits before this empty coverage checkpoint does.
		if _, err = tx.Exec(ctx, `UPDATE public.readmodel_backfills SET completed=true,enumeration=`+enumerationSQL+`,updated_at=clock_timestamp()
 WHERE organization_id=$1 AND model=`+modelSQL+` AND day=$2`, org, day); err != nil {
			return result, err
		}
		if err = commitShadowBackfill(ctx, tx, org, day, model, true); err != nil {
			return result, err
		}
		result.Completed = true
		return result, nil
	}
	event = "00000000-0000-0000-0000-000000000000"
	args := []any{org, day, day.AddDate(0, 0, 1), limit}
	if cursorSet {
		// A separate statement shape keeps the tuple seek indexable even when
		// PostgreSQL selects a generic plan after repeated batches.
		args = append(args, device)
	}
	rows, err := tx.Query(ctx, readmodelDeviceHoursQuery(cursorSet, model == "presence_v2"), args...)
	if err != nil {
		return result, err
	}
	type sourceKey struct {
		Device string
		At     *time.Time
	}
	keys, err := pgx.CollectRows(rows, pgx.RowToStructByPos[sourceKey])
	if err != nil {
		return result, err
	}
	var priorDevice string
	for _, key := range keys {
		if key.Device != priorDevice {
			result.Roots++
			priorDevice = key.Device
		}
	}
	result.Completed = result.Roots < limit
	if len(keys) > 0 {
		deviceIDs := make([]string, 0, len(keys))
		for _, key := range keys {
			if key.At != nil {
				deviceIDs = append(deviceIDs, key.Device)
			}
		}
		slices.Sort(deviceIDs)
		deviceIDs = slices.Compact(deviceIDs)
		// Acquire every device FK lock before any queue lock. An ingestion
		// transaction owns one device before pinning its possibly several buckets.
		rows, err = tx.Query(ctx, `SELECT id::text FROM public.readmodel_lock_devices($1,$2::uuid[],false) AS d(id)`, org, deviceIDs)
		if err != nil {
			return result, err
		}
		live, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return result, err
		}
		present := make(map[string]bool, len(live))
		for _, id := range live {
			present[id] = true
		}
		if globalConversations && len(live) > 0 {
			slices.Sort(live)
			rows, err = tx.Query(ctx, `SELECT id::text FROM public.try_conversation_global_devices($1,$2::uuid[],64) d(id)`, org, live)
			if err != nil {
				return result, err
			}
			claimed, claimErr := pgx.CollectRows(rows, pgx.RowTo[string])
			if claimErr != nil {
				return result, claimErr
			}
			coordinated := make(map[string]bool, len(claimed))
			for _, id := range claimed {
				coordinated[id] = true
			}
			prefix := 0
			for prefix < len(keys) {
				key := keys[prefix]
				if key.At != nil && present[key.Device] && !coordinated[key.Device] {
					break
				}
				prefix++
			}
			if prefix < len(keys) {
				keys = keys[:prefix]
				result.Completed = false
				result.Roots = 0
				previous := ""
				for _, key := range keys {
					if key.Device != previous {
						result.Roots++
						previous = key.Device
					}
				}
				if len(keys) == 0 {
					return result, nil
				}
			}
		}
		type bucketKey struct {
			Device string
			At     time.Time
		}
		seen := make(map[bucketKey]bool, len(keys))
		unique := []bucketKey{}
		for _, key := range keys {
			if key.At == nil {
				continue
			}
			bucket := bucketKey{key.Device, key.At.UTC().Truncate(time.Hour)}
			if present[key.Device] && !seen[bucket] {
				seen[bucket] = true
				unique = append(unique, bucket)
			}
		}
		slices.SortFunc(unique, func(a, b bucketKey) int {
			if a.Device < b.Device {
				return -1
			}
			if a.Device > b.Device {
				return 1
			}
			return a.At.Compare(b.At)
		})
		queuedDevices := make([]string, 0, len(unique))
		buckets := make([]time.Time, 0, len(unique))
		for _, bucket := range unique {
			queuedDevices = append(queuedDevices, bucket.Device)
			buckets = append(buckets, bucket.At)
		}
		if len(buckets) > 0 {
			tag, err := tx.Exec(ctx, `INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start)
 SELECT $1,device,true,'shadow',bucket FROM unnest($2::uuid[],$3::timestamptz[]) input(device,bucket)
 ON CONFLICT ON CONSTRAINT readmodel_work_pkey DO UPDATE SET dirty_models=readmodel_work.dirty_models | excluded.dirty_models
 WHERE readmodel_work.dirty_models<>(readmodel_work.dirty_models | excluded.dirty_models)`, org, queuedDevices, buckets)
			if err != nil {
				return result, err
			}
			result.Queued = tag.RowsAffected()
		}
		last := keys[len(keys)-1]
		device, event, cursorSet = last.Device, "00000000-0000-0000-0000-000000000000", true
	}
	if _, err = tx.Exec(ctx, `UPDATE public.readmodel_backfills SET cursor_set=$3,device_id=$4,event_id=$5,completed=$6,enumeration=`+enumerationSQL+`,updated_at=clock_timestamp()
 WHERE organization_id=$1 AND model=`+modelSQL+` AND day=$2`, org, day, cursorSet, device, event, result.Completed); err != nil {
		return result, err
	}
	if err = commitShadowBackfill(ctx, tx, org, day, model, result.Completed); err != nil {
		return result, err
	}
	return result, nil
}

func commitShadowBackfill(ctx context.Context, tx pgx.Tx, org string, day time.Time, model string, completed bool) error {
	if (model == "conversation_corr_v1" || model == "conversation_global_v3") && completed {
		// All source hours, their durable invalidations and both completion marks
		// commit together. Never certify presence from a conversation-only probe.
		if _, err := tx.Exec(ctx, `UPDATE public.readmodel_backfills SET completed=true,
 enumeration='device_hours_v1',updated_at=clock_timestamp()
 WHERE organization_id=$1 AND model='presence_v2' AND day=$2`, org, day); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
