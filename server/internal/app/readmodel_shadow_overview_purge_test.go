package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestShadowOverviewExpiredPublicationDoesNotWaitForPurge(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	drainShadowOverview(t, p, pool)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	old := time.Now().UTC().Truncate(time.Hour).Add(-40 * time.Hour)
	seedShadowOverview(t, p, p.device, old.Add(time.Minute), 3)
	// Reconstruct a summary and dirty marker that aged out before consumption.
	// Its deliberately stale count must never replace the retained source.
	if _, err := p.admin.Exec(ctx, `WITH header AS (
 INSERT INTO public.readmodel_shadow_overview_buckets(organization_id,device_id,bucket_start,built_at,source_events,first_event,last_event)
 VALUES($1,$2,$3,$3::timestamptz+interval '1 hour',1,$3::timestamptz+interval '1 minute',$3::timestamptz+interval '1 minute') RETURNING *)
 INSERT INTO public.readmodel_shadow_overview_rows(organization_id,device_id,bucket_start,provider,action,kind,events,first_event,last_event)
 SELECT organization_id,device_id,bucket_start,'synthetic-overview.example.invalid','observed','prompt',1,first_event,last_event FROM header`, p.org, p.device, old); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_shadow_overview_work(organization_id,device_id,bucket_start,queued_at,available_at)
 VALUES($1,$2,$3,clock_timestamp()-interval '1 second',clock_timestamp()-interval '1 second')`, p.org, p.device, old); err != nil {
		t.Fatal(err)
	}
	locker, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(locker)
	var locked int
	if err = locker.QueryRow(ctx, `SELECT 1 FROM public.readmodel_shadow_overview_buckets
 WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3 FOR UPDATE`, p.org, p.device, old).Scan(&locked); err != nil || locked != 1 {
		t.Fatal("could not hold the expired purge candidate", locked, err)
	}
	pass, err := processReadmodelBatchQueue(ctx, pool, p.org, 64, 0, false, "shadow", shadowOverviewReadmodelQueue, func(work context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
		if _, err := tx.Exec(work, `SET LOCAL lock_timeout='500ms'`); err != nil {
			return err
		}
		return publishShadowOverviewBuckets(work, tx, buckets)
	})
	if err != nil || pass.Published != 1 || pass.Deferred != 0 {
		t.Fatal("expired work waited for a purge-owned summary", pass, err)
	}
	var markers int
	if err := locker.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_shadow_overview_work
 WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3`, p.org, p.device, old).Scan(&markers); err != nil || markers != 0 {
		t.Fatal("expired marker was not acknowledged", markers, err)
	}
	if got := assertShadowOverviewExact(t, p, old, old.Add(time.Hour)); got != 3 {
		t.Fatal("a purge-owned expired summary hid retained facts", got)
	}
	rollbackReadmodelWork(locker)
	if _, err := maintainShadowOverview(ctx, pool, p.org); err != nil {
		t.Fatal(err)
	}
	var leftovers int
	if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.readmodel_shadow_overview_buckets WHERE organization_id=$1 AND bucket_start=$2)+
 (SELECT count(*) FROM public.readmodel_shadow_overview_rows WHERE organization_id=$1 AND bucket_start=$2)`, p.org, old).Scan(&leftovers); err != nil || leftovers != 0 {
		t.Fatal("maintenance did not remove the expired summary and its children", leftovers, err)
	}
}
