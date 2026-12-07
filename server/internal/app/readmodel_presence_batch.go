package app

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// Group by UTC day and read each selected source slice once for the whole batch.
// Aggregate before materializing: retained events never become a raw tuplestore.
// The final join keeps publication limited to the exact device/hour pairs.
func rebuildPresenceBuckets(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket) (err error) {
	if len(buckets) < 1 || len(buckets) > 64 {
		return errors.New("invalid presence publication batch")
	}
	// Reuse plans for the fixed hash models and their foreign-key checks. The
	// two temporal statements below use fresh unnamed extended-protocol plans,
	// so their scalar day bounds still prune before opening source leaves.
	var previous, applied string
	if err = tx.QueryRow(ctx, `WITH previous AS MATERIALIZED (SELECT current_setting('plan_cache_mode') mode)
 SELECT mode,set_config('plan_cache_mode','auto',true) FROM previous`).Scan(&previous, &applied); err != nil {
		return err
	}
	defer func() {
		_, restore := tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, previous)
		if err == nil {
			err = restore
		}
	}()
	org := buckets[0].OrganizationID
	groups := map[time.Time][]readmodelBucket{}
	type key struct {
		device string
		at     time.Time
	}
	seen := map[key]bool{}
	for _, b := range buckets {
		if b.OrganizationID != org || !validPresenceBucket(b) || seen[key{b.DeviceID, b.Start.UTC()}] {
			return errors.New("invalid or duplicate presence publication bucket")
		}
		seen[key{b.DeviceID, b.Start.UTC()}] = true
		day := b.Start.UTC().Truncate(24 * time.Hour)
		groups[day] = append(groups[day], b)
	}
	var now time.Time
	var days int
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp(),days FROM public.readmodel_lock_parents($1) AS s(days)`, org).Scan(&now, &days); err != nil {
		return err
	}
	if days < 1 || days > maxDataRetentionDays {
		return errors.New("invalid presence batch retention horizon")
	}
	identity, err := readReadmodelIdentityPolicy(ctx, tx, org)
	if err != nil {
		return err
	}
	cutoff := now.UTC().AddDate(0, 0, -days)
	var expiredDevices []string
	var expiredStarts []time.Time
	for day, group := range groups {
		retained := group[:0]
		for _, b := range group {
			if !b.Start.Add(time.Hour).After(now.UTC().AddDate(0, 0, -maxDataRetentionDays)) {
				expiredDevices, expiredStarts = append(expiredDevices, b.DeviceID), append(expiredStarts, b.Start)
			} else {
				retained = append(retained, b)
			}
		}
		if len(retained) == 0 {
			delete(groups, day)
		} else {
			groups[day] = retained
		}
	}
	if len(expiredDevices) > 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM public.readmodel_presence_buckets h USING unnest($2::uuid[],$3::timestamptz[]) b(device,bucket)
 WHERE h.organization_id=$1 AND h.device_id=b.device AND h.bucket_start=b.bucket`, org, expiredDevices, expiredStarts); err != nil {
			return err
		}
	}
	ordered := make([]time.Time, 0, len(groups))
	for day := range groups {
		ordered = append(ordered, day)
	}
	slices.SortFunc(ordered, func(a, b time.Time) int { return a.Compare(b) })
	for _, day := range ordered {
		devices := make([]string, 0, len(groups[day]))
		starts := make([]time.Time, 0, len(groups[day]))
		from, until := groups[day][0].Start, groups[day][0].Start.Add(time.Hour)
		for _, b := range groups[day] {
			devices = append(devices, b.DeviceID)
			starts = append(starts, b.Start)
			if b.Start.Before(from) {
				from = b.Start
			}
			if end := b.Start.Add(time.Hour); end.After(until) {
				until = end
			}
		}
		if _, err := tx.Exec(ctx, `WITH source AS MATERIALIZED (
 SELECT e.device_id,date_trunc('hour',e.occurred_at,'UTC') bucket,e.provider,
 count(*) visits,count(*) FILTER(WHERE e.action='blocked') blocked,min(e.occurred_at) first_seen,max(e.occurred_at) last_seen
 FROM public.shadow_events e WHERE e.organization_id=$1 AND e.device_id=ANY($2::uuid[])
 AND e.occurred_at>=$7 AND e.occurred_at<$8 AND e.occurred_at>=$6 AND e.detector='presence'
 AND date_trunc('hour',e.occurred_at,'UTC')=ANY($3::timestamptz[])
 GROUP BY e.device_id,date_trunc('hour',e.occurred_at,'UTC'),e.provider
 ), totals AS (
 SELECT device_id,bucket,sum(visits) source_events,min(first_seen) first_at FROM source GROUP BY device_id,bucket
 ), buckets AS (
 INSERT INTO public.readmodel_presence_buckets(organization_id,device_id,bucket_start,retention_days,built_at,valid_until,source_events)
 SELECT $1,b.device,b.bucket,$4::integer,$5::timestamptz,coalesce(e.first_at+$4::integer*interval '24 hours','infinity'::timestamptz),coalesce(e.source_events,0)
 FROM unnest($2::uuid[],$3::timestamptz[]) b(device,bucket)
 LEFT JOIN totals e ON e.device_id=b.device AND e.bucket=b.bucket
 ON CONFLICT(organization_id,device_id,bucket_start) DO UPDATE SET retention_days=excluded.retention_days,built_at=excluded.built_at,
 valid_until=excluded.valid_until,source_events=excluded.source_events
 RETURNING organization_id,device_id,bucket_start
 ), removed AS (
 DELETE FROM public.readmodel_presence_hours h USING buckets b
 WHERE h.organization_id=b.organization_id AND h.device_id=b.device_id AND h.bucket_start=b.bucket_start
 AND NOT EXISTS(SELECT 1 FROM source s WHERE (s.device_id,s.bucket,s.provider)=(h.device_id,h.bucket_start,h.provider))
 ) INSERT INTO public.readmodel_presence_hours AS h(organization_id,device_id,bucket_start,provider,visits,blocked,first_seen,last_seen)
 SELECT b.organization_id,b.device_id,b.bucket_start,e.provider,e.visits,e.blocked,e.first_seen,e.last_seen
 FROM buckets b JOIN source e ON e.device_id=b.device_id AND e.bucket=b.bucket_start
 ON CONFLICT(organization_id,device_id,bucket_start,provider) DO UPDATE
 SET visits=excluded.visits,blocked=excluded.blocked,first_seen=excluded.first_seen,last_seen=excluded.last_seen
 WHERE (h.visits,h.blocked,h.first_seen,h.last_seen) IS DISTINCT FROM
       (excluded.visits,excluded.blocked,excluded.first_seen,excluded.last_seen)`, pgx.QueryExecModeExec, org, devices, starts, days, now, cutoff, from, until); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT public.rebuild_presence_account_hours($1,$2,$3,$4)`, org, devices, starts, identity.Days); err != nil {
			return err
		}
	}
	return rebuildPresenceDaysWithIdentity(ctx, tx, buckets, days, identity.Days)
}
