package app

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPresenceReadmodelDaysExactHybridAndRollback(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -2)
	prepareFixtureFactDay(t, p.admin, day)
	host := "synthetic-daily.example.invalid"
	seedPresenceReadmodel(t, p, day.Add(time.Hour), 1, host, "observed", "presence")
	seedPresenceReadmodel(t, p, day.Add(2*time.Hour), 2, host, "blocked", "presence")
	if result, err := presenceBackfillBatch(ctx, pool, p.org, day, 500); err != nil || !result.Completed {
		t.Fatal(result, err)
	}
	read := func(want int) {
		t.Helper()
		tx, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		var visits int
		if err = tx.QueryRow(ctx, `SELECT coalesce(sum(visits),0) FROM public.read_presence_devices($1,$2,$3,$4)`, p.org, host, day, day.AddDate(0, 0, 1)).Scan(&visits); err != nil || visits != want {
			t.Fatal("daily/hybrid reader lost or duplicated visits", visits, want, err)
		}
	}
	if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || !result.Published {
		t.Fatal(result, err)
	}
	read(2) // The other hour remains dirty; a partial daily rollup is unusable.
	if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || !result.Published {
		t.Fatal(result, err)
	}
	read(2)
	var visits, blocked int
	if err := p.admin.QueryRow(ctx, `SELECT visits,blocked FROM public.readmodel_presence_days WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3 AND provider=$4`, p.org, p.device, day, host).Scan(&visits, &blocked); err != nil || visits != 2 || blocked != 1 {
		t.Fatal(visits, blocked, err)
	}
	// A complete day uses its day rows, rather than summing all its hour rows.
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE public.readmodel_presence_hours SET visits=1000 WHERE organization_id=$1 AND provider=$2`, p.org, host); err != nil {
		t.Fatal(err)
	}
	if err = tx.QueryRow(ctx, `SELECT sum(visits) FROM public.read_presence_devices($1,$2,$3,$4)`, p.org, host, day, day.AddDate(0, 0, 1)).Scan(&visits); err != nil || visits != 2 {
		t.Fatal("clean daily reader still scanned hours", visits, err)
	}
	_ = tx.Rollback(ctx)
	seedPresenceReadmodel(t, p, day.Add(3*time.Hour), 3, host, "observed", "presence")
	read(3)
	if result, err := processReadmodelBatch(ctx, pool, p.org, 64, func(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
		if err := rebuildPresenceBuckets(ctx, tx, buckets); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `SELECT 1/0`)
		return err
	}); err == nil || result.Published != 0 {
		t.Fatal("failed daily publication acknowledged work", result, err)
	}
	read(3)
	if err := p.admin.QueryRow(ctx, `SELECT visits FROM public.readmodel_presence_days WHERE organization_id=$1 AND provider=$2`, p.org, host).Scan(&visits); err != nil || visits != 2 {
		t.Fatal("failed publication leaked a daily row", visits, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_work SET available_at=clock_timestamp() WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if result, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || result.Published != 1 {
		t.Fatal(result, err)
	}
	read(3)
	// Partial UTC days must still use the exact source/hour boundaries.
	tx, err = tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = tx.QueryRow(ctx, `SELECT sum(visits) FROM public.read_presence_devices($1,$2,$3,$4)`, p.org, host, day.Add(90*time.Minute), day.Add(150*time.Minute)).Scan(&visits); err != nil || visits != 1 {
		t.Fatal("partial day used an unbounded summary", visits, err)
	}
}

func TestPresenceReadmodelDaysConcurrentHoursKeepEveryCommit(t *testing.T) {
	p, pool := newRestrictedProjectorFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -2)
	prepareFixtureFactDay(t, p.admin, day)
	host := "synthetic-concurrent-daily.example.invalid"
	seedPresenceReadmodel(t, p, day.Add(time.Hour), 1, host, "observed", "presence")
	seedPresenceReadmodel(t, p, day.Add(2*time.Hour), 2, host, "blocked", "presence")
	claimed := make(chan struct{}, 2)
	release := make(chan struct{})
	errors := make(chan error, 2)
	for range 2 {
		go func() {
			result, err := processReadmodelBucket(ctx, pool, p.org, func(ctx context.Context, tx pgx.Tx, b readmodelBucket) error {
				claimed <- struct{}{}
				select {
				case <-release:
				case <-ctx.Done():
					return ctx.Err()
				}
				return rebuildPresenceBucket(ctx, tx, b)
			})
			if err == nil && !result.Published {
				err = fmt.Errorf("concurrent hour was not published")
			}
			errors <- err
		}()
	}
	for range 2 {
		select {
		case <-claimed:
		case <-time.After(3 * time.Second):
			close(release)
			t.Fatal("workers failed to claim separate hours")
		}
	}
	close(release)
	for range 2 {
		if err := <-errors; err != nil {
			t.Fatal(err)
		}
	}
	var visits, blocked, dirty int
	if err := p.admin.QueryRow(ctx, `SELECT visits,blocked,(SELECT count(*) FROM public.readmodel_work) FROM public.readmodel_presence_days WHERE organization_id=$1 AND provider=$2`, p.org, host).Scan(&visits, &blocked, &dirty); err != nil || visits != 2 || blocked != 1 || dirty != 0 {
		t.Fatal("concurrent days lost an hour", visits, blocked, dirty, err)
	}
}
