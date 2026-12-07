package app

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Serialize a device/day after publishing its hours. A waiting publisher takes a
// fresh statement snapshot after the prior commit, so different hour markers
// cannot overwrite a day with a partial rollup. Readers reject every dirty day.
func rebuildPresenceDays(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket, days int) error {
	if len(buckets) < 1 || len(buckets) > 64 || days < 1 || days > maxDataRetentionDays {
		return errors.New("invalid presence day publication")
	}
	identity, err := readReadmodelIdentityPolicy(ctx, tx, buckets[0].OrganizationID)
	if err != nil {
		return err
	}
	return rebuildPresenceDaysWithIdentity(ctx, tx, buckets, days, identity.Days)
}

// The batch publisher already holds the organization-chain privacy barrier.
// Reuse its resolved policy without another inheritance walk or tenant switch.
func rebuildPresenceDaysWithIdentity(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket, days, identityDays int) error {
	if len(buckets) < 1 || len(buckets) > 64 || days < 1 || days > maxDataRetentionDays {
		return errors.New("invalid presence day publication")
	}
	type key struct {
		device string
		day    time.Time
	}
	org := buckets[0].OrganizationID
	if identityDays < 7 || identityDays > maxDataRetentionDays {
		return errors.New("invalid presence day identity retention")
	}
	seen := map[key]bool{}
	var keys []key
	for _, bucket := range buckets {
		if bucket.OrganizationID != org || !validPresenceBucket(bucket) {
			return errors.New("invalid presence day scope")
		}
		k := key{bucket.DeviceID, bucket.Start.UTC().Truncate(24 * time.Hour)}
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b key) int {
		if comparison := a.day.Compare(b.day); comparison != 0 {
			return comparison
		}
		return strings.Compare(a.device, b.device)
	})
	invalidatesHistory := false
	for offset := 0; offset < len(keys); {
		day := keys[offset].day
		var devices []string
		for offset < len(keys) && keys[offset].day.Equal(day) {
			devices = append(devices, keys[offset].device)
			offset++
		}
		var expired, closedHistory bool
		if err := tx.QueryRow(ctx, `SELECT $1::timestamptz<=statement_timestamp()-1095*interval '24 hours',
 $1::timestamptz<=date_trunc('day',statement_timestamp(),'UTC') AND $1::timestamptz>date_trunc('day',statement_timestamp(),'UTC')-30*interval '24 hours'`, day.AddDate(0, 0, 1)).Scan(&expired, &closedHistory); err != nil {
			return err
		}
		if expired {
			if _, err := tx.Exec(ctx, `DELETE FROM public.readmodel_presence_day_buckets WHERE organization_id=$1 AND device_id=ANY($2::uuid[]) AND bucket_start=$3`, org, devices, day); err != nil {
				return err
			}
			continue
		}
		// Separate commands retain fresh READ COMMITTED snapshots after a
		// waiting day-header pin, while batching the writes saves round trips.
		var writes pgx.Batch
		writes.Queue(`INSERT INTO public.readmodel_presence_day_buckets(organization_id,device_id,bucket_start,retention_days,built_at,valid_until,source_events)
 SELECT $1,b.device,$3,$4,clock_timestamp(),'-infinity',0 FROM unnest($2::uuid[]) b(device) ORDER BY b.device
 ON CONFLICT(organization_id,device_id,bucket_start) DO UPDATE SET built_at=readmodel_presence_day_buckets.built_at WHERE false`, org, devices, day, days)
		writes.Queue(`WITH totals AS MATERIALIZED (
 SELECT b.device,t.valid_until,t.source_events FROM unnest($2::uuid[]) b(device) CROSS JOIN LATERAL (
 SELECT coalesce(min(CASE WHEN retention_days=$4 THEN valid_until ELSE '-infinity'::timestamptz END),'infinity'::timestamptz) valid_until,
 coalesce(sum(source_events),0)::bigint source_events FROM public.readmodel_presence_buckets
 WHERE organization_id=$1 AND device_id=b.device AND bucket_start>=$3 AND bucket_start<$5 OFFSET 0) t)
 UPDATE public.readmodel_presence_day_buckets h SET retention_days=$4,built_at=clock_timestamp(),valid_until=t.valid_until,source_events=t.source_events
 FROM totals t WHERE h.organization_id=$1 AND h.device_id=t.device AND h.bucket_start=$3`, org, devices, day, days, day.AddDate(0, 0, 1))
		writes.Queue(`WITH source AS MATERIALIZED (
 SELECT b.device,h.provider,sum(h.visits) visits,sum(h.blocked) blocked,min(h.first_seen) first_seen,max(h.last_seen) last_seen
 FROM unnest($2::uuid[]) b(device) CROSS JOIN LATERAL (
 SELECT provider,visits,blocked,first_seen,last_seen FROM public.readmodel_presence_hours
 WHERE organization_id=$1 AND device_id=b.device AND bucket_start>=$3 AND bucket_start<$4 OFFSET 0) h
 GROUP BY b.device,h.provider
 ), removed AS (
 DELETE FROM public.readmodel_presence_days h
 WHERE h.organization_id=$1 AND h.device_id=ANY($2::uuid[]) AND h.bucket_start=$3
 AND NOT EXISTS(SELECT 1 FROM source s WHERE s.device=h.device_id AND s.provider=h.provider)
 ) INSERT INTO public.readmodel_presence_days AS h(organization_id,device_id,bucket_start,provider,visits,blocked,first_seen,last_seen)
 SELECT $1,device,$3,provider,visits,blocked,first_seen,last_seen FROM source
 ON CONFLICT(organization_id,device_id,bucket_start,provider) DO UPDATE
 SET visits=excluded.visits,blocked=excluded.blocked,first_seen=excluded.first_seen,last_seen=excluded.last_seen
 WHERE (h.visits,h.blocked,h.first_seen,h.last_seen) IS DISTINCT FROM
       (excluded.visits,excluded.blocked,excluded.first_seen,excluded.last_seen)`, org, devices, day, day.AddDate(0, 0, 1))
		writes.Queue(`SELECT public.rebuild_presence_account_days($1,$2,$3,$4)`, org, devices, day, identityDays)
		if err := tx.SendBatch(ctx, &writes).Close(); err != nil {
			return err
		}
		invalidatesHistory = invalidatesHistory || closedHistory
	}
	// Hold the shared organization epoch only after all daily work is finished.
	// Its invalidation and every rebuilt day still become visible atomically.
	if invalidatesHistory {
		_, err := tx.Exec(ctx, `SELECT public.bump_presence_history($1)`, org)
		return err
	}
	return nil
}
