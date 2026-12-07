package app

import (
	"context"
	"testing"
	"time"
)

func TestPresenceReadmodelHybridReadsRemainExact(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	host := "synthetic-hybrid.example.invalid"
	seedPresenceReadmodel(t, p, at.Add(10*time.Minute), 1, host, "observed", "presence")
	seedPresenceReadmodel(t, p, at.Add(20*time.Minute), 2, host, "blocked", "presence")
	read := func(from, to time.Time, want int) {
		t.Helper()
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		var actual int
		if err = tx.QueryRow(ctx, `SELECT coalesce(sum(visits),0) FROM public.read_presence_devices($1,$2,$3,$4)`, p.org, host, from, to).Scan(&actual); err != nil || actual != want {
			t.Fatal("hybrid source/model presence count differs", actual, want, err)
		}
		var canonical int
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND provider=$2 AND detector='presence'
 AND occurred_at>=$3 AND occurred_at<$4 AND occurred_at>=statement_timestamp()-(SELECT retention_days FROM settings WHERE organization_id=$1)*interval '24 hours'`, p.org, host, from, to).Scan(&canonical); err != nil || actual != canonical {
			t.Fatal("hybrid result differs from current retained source", actual, canonical, err)
		}
	}
	read(at, at.Add(time.Hour), 2)
	if result, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || result.Published != 1 {
		t.Fatal(result, err)
	}
	// Completed means all existing source buckets have durable invalidations;
	// publication can still be pending after this checkpoint commits.
	if result, err := presenceBackfillBatch(ctx, pool, p.org, at.Truncate(24*time.Hour), 500); err != nil || !result.Completed {
		t.Fatal(result, err)
	}
	read(at, at.Add(time.Hour), 2)
	if result, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || result.Published != 1 {
		t.Fatal(result, err)
	}
	read(at, at.Add(time.Hour), 2)
	read(at.Add(15*time.Minute), at.Add(time.Hour), 1)
	read(at, at.Add(15*time.Minute), 1)
	seedPresenceReadmodel(t, p, at.Add(30*time.Minute), 3, host, "observed", "presence")
	read(at, at.Add(time.Hour), 3)
	if _, err := p.admin.Exec(ctx, `DELETE FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id='d6000000-0000-4000-8000-000000000001' AND occurred_at=$3`, p.org, p.device, at.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	read(at, at.Add(time.Hour), 2)
	if result, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || result.Published != 1 {
		t.Fatal(result, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE readmodel_presence_buckets SET valid_until=now()-interval '1 second'; UPDATE readmodel_presence_hours SET visits=777`); err != nil {
		t.Fatal(err)
	}
	read(at, at.Add(time.Hour), 2)
	if _, err := p.admin.Exec(ctx, `UPDATE readmodel_presence_buckets SET valid_until='infinity'`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	read(at, at.Add(time.Hour), 2)
}

func TestPresenceReadmodelHybridScopeWindowAndTimezone(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	host := "synthetic-hybrid.example.invalid"
	seedPresenceReadmodel(t, p, at, 1, host, "observed", "presence")
	if result, err := presenceBackfillBatch(ctx, pool, p.org, at.Truncate(24*time.Hour), 500); err != nil || !result.Completed {
		t.Fatal(result, err)
	}
	if _, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SET LOCAL TimeZone='Pacific/Auckland'`); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = tx.QueryRow(ctx, `SELECT coalesce(sum(visits),0) FROM public.read_presence_devices($1,$2,$3,$4)`, p.org, host, at, at.Add(time.Hour)).Scan(&count); err != nil || count != 1 {
		t.Fatal("hybrid coverage depended on session timezone", count, err)
	}
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.read_presence_devices($1,$2,$3,$4)`, "d9540000-0000-4000-8000-000000000001", host, at, at.Add(time.Hour)).Scan(&count); err != nil || count != 0 {
		t.Fatal("hybrid function escaped current tenant", count, err)
	}
	_ = tx.Rollback(ctx)
	for _, bounds := range [][2]time.Time{{at, at}, {at, at.Add(-time.Hour)}, {at, at.Add(32 * 24 * time.Hour)}} {
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SELECT * FROM public.read_presence_devices($1,$2,$3,$4)`, p.org, host, bounds[0], bounds[1]); err == nil {
			_ = tx.Rollback(ctx)
			t.Fatal("hybrid reader accepted an invalid interactive range", bounds)
		}
		_ = tx.Rollback(ctx)
	}
}
