package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestEmptyPartitionsAreDroppedOnlyBeyondRetention(t *testing.T) {
	f, _, device := privacyFixture(t)
	ctx := context.Background()
	config, err := pgxpool.ParseConfig(f.a.config.MigrationURL)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	now := time.Now().UTC()
	today := now.Truncate(24 * time.Hour)
	horizon, err := partitionHorizonDays(ctx, pool)
	if err != nil || horizon > maxDataRetentionDays-40 {
		t.Fatal("unexpected horizon", horizon, err)
	}
	var before int
	if err = f.admin.QueryRow(ctx, "SELECT retention_days FROM settings WHERE organization_id=$1", f.org).Scan(&before); err != nil {
		t.Fatal(err)
	}
	setRetention := func(days int) {
		t.Helper()
		if _, err := f.admin.Exec(ctx, "UPDATE settings SET retention_days=$2 WHERE organization_id=$1", f.org, days); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { setRetention(before) })
	tables := []string{"shadow_events", "shadow_content", "detector_health", "detector_candidate_observations", "events", "dlp_decisions"}
	at := func(offset int) time.Time { return today.AddDate(0, 0, -offset) }
	exists := func(table string, offset int) (found bool) {
		t.Helper()
		if err := f.admin.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", "milvago_storage."+table+"_d"+at(offset).Format("20060102")).Scan(&found); err != nil {
			t.Fatal(err)
		}
		return found
	}
	kept, empty, full := horizon+3, horizon+20, horizon+21
	for _, offset := range []int{kept, empty, full} {
		for _, table := range tables {
			if err = prepareFactStorageDay(ctx, pool, table, at(offset)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err = f.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,labels,sensitivity)
 VALUES($1,$2,gen_random_uuid(),$3,'prompt','synthetic.example.invalid','synthetic','browser','observed',1,1,'[]','normal')`, f.org, device, at(full).Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	drop := func(done func() bool) {
		t.Helper()
		for pass := 0; pass < 10; pass++ {
			if err := dropEmptyPartitions(ctx, pool, now); err != nil {
				t.Fatal(err)
			}
			if done() {
				return
			}
		}
	}
	gone := func(offset int) func() bool {
		return func() bool {
			for _, table := range tables {
				if exists(table, offset) {
					return false
				}
			}
			return true
		}
	}
	drop(gone(empty))
	for _, table := range tables {
		if exists(table, empty) {
			t.Fatal("an empty expired day survived", table)
		}
		if !exists(table, kept) {
			t.Fatal("a day within the margin was dropped", table)
		}
	}
	// One row, invisible to the migration role, protects its day and dependent.
	if !exists("shadow_events", full) || !exists("shadow_content", full) {
		t.Fatal("a day holding a row was dropped")
	}
	if err = dropEmptyPartitionDay(ctx, pool, []string{"shadow_events", "shadow_content"}, at(full).Format("20060102")); err != nil || !exists("shadow_events", full) {
		t.Fatal("the check under lock let a row go", err)
	}
	if err = f.a.purgeExpiredFactBatches(ctx, f.org); err != nil {
		t.Fatal(err)
	}
	if _, err = f.admin.Exec(ctx, "VACUUM milvago_storage.shadow_events_d"+at(full).Format("20060102")); err != nil {
		t.Fatal(err)
	}
	drop(gone(full))
	if !gone(full)() {
		t.Fatal("a purged day survived")
	}
	// A retention increase makes the dropped days writable again and keeps them.
	setRetention(full)
	for pass := 0; pass < 10 && !exists("shadow_events", full); pass++ {
		if err = prepareRetainedPartitions(ctx, pool, today); err != nil {
			t.Fatal(err)
		}
	}
	if err = dropEmptyPartitions(ctx, pool, now); err != nil {
		t.Fatal(err)
	}
	if !exists("shadow_events", full) || !exists("shadow_events", empty) {
		t.Fatal("a retention increase left a day without partition")
	}
}
