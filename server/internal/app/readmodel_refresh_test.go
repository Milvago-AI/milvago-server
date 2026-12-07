package app

import (
	"context"
	"testing"
	"time"
)

func TestPresenceReadmodelClockRefreshWithoutNewIngestion(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	var at time.Time
	if err := p.admin.QueryRow(ctx, `SELECT clock_timestamp()-interval '24 hours'+interval '1 second'`).Scan(&at); err != nil {
		t.Fatal(err)
	}
	seedPresenceReadmodel(t, p, at, 1, "one.example.invalid", "observed", "presence")
	if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || !result.Published {
		t.Fatal(result, err)
	}
	var deadline time.Time
	var visits int
	if err := p.admin.QueryRow(ctx, `SELECT valid_until,(SELECT sum(visits) FROM readmodel_presence_hours) FROM readmodel_presence_buckets`).Scan(&deadline, &visits); err != nil || visits != 1 {
		t.Fatal("source did not enter its last retained second", visits, err)
	}
	if count, err := enqueuePresenceRefreshBatch(ctx, pool, p.org, 1); err != nil || count != 0 {
		t.Fatal("unexpired model was requeued", count, err)
	}
	for {
		var expired bool
		if err := p.admin.QueryRow(ctx, `SELECT clock_timestamp()>$1`, deadline).Scan(&expired); err != nil {
			t.Fatal(err)
		}
		if expired {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("database expiry was not observed", ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	if count, err := enqueuePresenceRefreshBatch(ctx, pool, p.org, 1); err != nil || count != 1 {
		t.Fatal("clock alone did not invalidate retained counts", count, err)
	}
	if count, err := enqueuePresenceRefreshBatch(ctx, pool, p.org, 1); err != nil || count != 0 {
		t.Fatal("already dirty clock work was repeatedly inserted", count, err)
	}
	var queued time.Time
	if err := p.admin.QueryRow(ctx, `SELECT queued_at FROM readmodel_work`).Scan(&queued); err != nil || !queued.Equal(deadline) {
		t.Fatal("freshness age hid the actual expiry deadline", queued, deadline, err)
	}
	if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || !result.Published {
		t.Fatal("clock-invalidated model did not recover", result, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_presence_hours`).Scan(&visits); err != nil || visits != 0 {
		t.Fatal("expired presence remained in the rebuilt model", visits, err)
	}
}

func TestPresenceReadmodelPolicyRefreshBothDirectionsAndBoundedBatch(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Hour).Add(-48 * time.Hour)
	seedPresenceReadmodel(t, p, at, 1, "one.example.invalid", "observed", "presence")
	seedPresenceReadmodel(t, p, at.Add(time.Hour), 2, "one.example.invalid", "observed", "presence")
	for range 2 {
		if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || !result.Published {
			t.Fatal(result, err)
		}
	}
	for _, days := range []int{3, 1} {
		if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=$2 WHERE organization_id=$1`, p.org, days); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if count, err := enqueuePresenceRefreshBatch(ctx, pool, p.org, 1); err != nil || count != 1 {
				t.Fatal("policy refresh did not obey its one-bucket bound", count, err)
			}
		}
		if count, err := enqueuePresenceRefreshBatch(ctx, pool, p.org, 1); err != nil || count != 0 {
			t.Fatal("dirty policy work starved the remaining scan", count, err)
		}
		for range 2 {
			if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || !result.Published {
				t.Fatal(result, err)
			}
		}
		var visits int
		if err := p.admin.QueryRow(ctx, `SELECT coalesce(sum(visits),0) FROM readmodel_presence_hours`).Scan(&visits); err != nil || (days == 3 && visits != 2) || (days == 1 && visits != 0) {
			t.Fatal("model disagreed with currently retained source facts", days, visits, err)
		}
		if count, err := enqueuePresenceRefreshBatch(ctx, pool, p.org, 1); err != nil || count != 0 {
			t.Fatal("converged policy did not become idle", count, err)
		}
	}
	for _, limit := range []int{-1, 0, 501} {
		if _, err := enqueuePresenceRefreshBatch(ctx, nil, p.org, limit); err == nil {
			t.Fatal("invalid refresh bound accepted")
		}
	}
}

func TestPresenceReadmodelHardHorizonDiscardsLateWork(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	var now time.Time
	if err := p.admin.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	old := now.UTC().Truncate(time.Hour).AddDate(0, 0, -maxDataRetentionDays-1)
	second := old.Add(time.Hour)
	boundary := now.UTC().Truncate(time.Hour).AddDate(0, 0, -maxDataRetentionDays)
	if _, err := p.admin.Exec(ctx, `INSERT INTO readmodel_presence_buckets(organization_id,device_id,bucket_start,retention_days,built_at,valid_until,source_events)
 SELECT $1,$2,b,s.retention_days,clock_timestamp(),'infinity',0 FROM unnest($3::timestamptz[]) b CROSS JOIN settings s WHERE s.organization_id=$1`, p.org, p.device, []time.Time{old, second, boundary}); err != nil {
		t.Fatal(err)
	}
	enqueueOld := func() {
		t.Helper()
		if _, err := p.admin.Exec(ctx, `INSERT INTO readmodel_work(organization_id,device_id,device_scoped,family,bucket_start) VALUES($1,$2,true,'shadow',$3)`, p.org, p.device, old); err != nil {
			t.Fatal(err)
		}
	}
	enqueueOld()
	if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || !result.Published {
		t.Fatal("late single-bucket work was not acknowledged", result, err)
	}
	if count, err := enqueuePresenceRefreshBatch(ctx, pool, p.org, 1); err != nil || count != 1 {
		t.Fatal("empty expired header was not scheduled within its bound", count, err)
	}
	if result, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || result.Published != 1 {
		t.Fatal("expired header batch was not collected", result, err)
	}
	// An old coordinator snapshot may enqueue again after the source partition
	// and its derived state were retired. Neither builder may recreate a header.
	enqueueOld()
	if result, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || result.Published != 1 {
		t.Fatal("replayed old coordinator work did not converge", result, err)
	}
	var headers, boundaryHeaders, work int
	if err := p.admin.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE bucket_start=$2),(SELECT count(*) FROM readmodel_work WHERE organization_id=$1)
 FROM readmodel_presence_buckets WHERE organization_id=$1`, p.org, boundary).Scan(&headers, &boundaryHeaders, &work); err != nil || headers != 1 || boundaryHeaders != 1 || work != 0 {
		t.Fatal("hard-horizon collection recreated old state or removed the partial boundary hour", headers, boundaryHeaders, work, err)
	}
	if count, err := enqueuePresenceRefreshBatch(ctx, pool, p.org, 1); err != nil || count != 0 {
		t.Fatal("partially retained boundary hour was collected", count, err)
	}
}

func TestPresenceReadmodelRefreshSkipsDeviceBeforeQueueForeignKey(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedPresenceReadmodel(t, p, at, 1, "one.example.invalid", "observed", "presence")
	if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || !result.Published {
		t.Fatal(result, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE readmodel_presence_buckets SET valid_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	producer, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Rollback(ctx)
	var present int
	if err = producer.QueryRow(ctx, `SELECT 1 FROM devices WHERE organization_id=$1 AND id=$2 FOR UPDATE`, p.org, p.device).Scan(&present); err != nil {
		t.Fatal(err)
	}
	refresh, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if count, err := enqueuePresenceRefreshBatch(refresh, pool, p.org, 1); err != nil || count != 0 {
		t.Fatal("refresh waited for an ingestion device after inserting its marker", count, err)
	}
	if _, err = producer.Exec(ctx, syntheticOutboxEventSQL, p.org, p.device, "d9400000-0000-4000-8000-000000000001", at.Add(time.Minute)); err != nil {
		t.Fatal("refresh left a marker blocking the in-flight source", err)
	}
	if err = producer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if result, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || result.Published != 1 {
		t.Fatal("source invalidation was lost after skipped refresh", result, err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE readmodel_presence_buckets SET valid_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if count, err := enqueuePresenceRefreshBatch(ctx, pool, p.org, 1); err != nil || count != 1 {
		t.Fatal("idle device did not become refreshable again", count, err)
	}
}
