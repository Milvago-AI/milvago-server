package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPartitionsFollowConfiguredRetention(t *testing.T) {
	f, _, _ := privacyFixture(t)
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
	start, err := partitionHorizonDays(ctx, pool)
	if err != nil || start < before || start > maxDataRetentionDays-3 {
		t.Fatal("unexpected initial horizon", start, before, err)
	}
	today := time.Now().UTC().Truncate(24 * time.Hour)
	tables := []string{"shadow_events", "shadow_content", "events", "dlp_decisions"}
	exists := func(table string, offset int) (found bool) {
		t.Helper()
		if err := f.admin.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", "milvago_storage."+table+"_d"+today.AddDate(0, 0, -offset).Format("20060102")).Scan(&found); err != nil {
			t.Fatal(err)
		}
		return found
	}
	// Drop one recent day per table family, as a retention increase would find it.
	setRetention(start + 2)
	if horizon, err := partitionHorizonDays(ctx, pool); err != nil || horizon != start+2 {
		t.Fatal("horizon ignores the longest retention", horizon, err)
	}
	for pass := 0; pass < 6 && !exists("shadow_events", start+2); pass++ {
		if err = prepareRetainedPartitions(ctx, pool, today); err != nil {
			t.Fatal(err)
		}
	}
	for _, table := range tables {
		if !exists(table, 1) || !exists(table, start+2) {
			t.Fatal("a retained day has no partition", table)
		}
		if exists(table, start+3) {
			t.Fatal("an unreachable day was prepared", table)
		}
	}
	// A repeated pass and a shorter retention neither fail nor remove a day.
	setRetention(1)
	if err = prepareRetainedPartitions(ctx, pool, today); err != nil {
		t.Fatal(err)
	}
	if !exists("shadow_events", start+2) {
		t.Fatal("a shorter retention dropped a partition")
	}
}
