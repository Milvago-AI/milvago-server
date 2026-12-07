package app

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestReadmodelWorkerStatisticsKeepInheritedEstimatesAndClosedOwnerScope(t *testing.T) {
	p, pool, at := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	for range len(readmodelStatisticsParents) {
		if err := refreshReadmodelStatistics(ctx, p.admin); err != nil {
			t.Fatal(err)
		}
	}
	var tracked, installed int
	var tuples float64
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM milvago_storage.temporal_statistics s
 JOIN pg_class c ON c.oid=s.table_oid WHERE c.relnamespace='public'::regnamespace AND c.relname=ANY($1::text[])`, readmodelStatisticsParents).Scan(&tracked); err != nil {
		t.Fatal(err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind IN ('p','r')
 AND relowner=current_user::regrole AND relname=ANY($1::text[])`, readmodelStatisticsParents).Scan(&installed); err != nil || tracked != installed {
		t.Fatal("bounded model statistics maintenance starved a relation", tracked, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT reltuples FROM pg_class WHERE oid='public.readmodel_presence_days'::regclass`).Scan(&tuples); err != nil || tuples != 1 {
		t.Fatal("partitioned model parent lacks inherited row estimates", tuples, err)
	}
	if err := analyzeReadmodelParent(ctx, p.admin, "users"); err == nil {
		t.Fatal("model statistics accepted a relation outside its closed scope")
	}
	if err := analyzeReadmodelParent(ctx, p.a.db, "readmodel_presence_days"); err == nil {
		t.Fatal("API principal acquired model statistics authority")
	}
	if err := analyzeReadmodelParent(ctx, pool, "readmodel_presence_days"); err == nil {
		t.Fatal("projector principal acquired model statistics authority")
	}
	// A later publication still uses the normal exact model, after its owner
	// sampled it; statistics maintenance must not mutate bucket contents.
	seedPresenceReadmodel(t, p, at.Add(3*time.Minute), 3, snapshotFixtureHost, "observed", "presence")
	if result, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || result.Published != 1 {
		t.Fatal(result, err)
	}
}

func TestReadmodelWorkerStatisticsCatalogueCoversDeliveredModels(t *testing.T) {
	known := map[string]bool{}
	for _, name := range readmodelStatisticsParents {
		if known[name] {
			t.Fatal("duplicate model statistics entry", name)
		}
		known[name] = true
	}
	sources, err := filepath.Glob("*.sql")
	if err != nil || len(sources) == 0 {
		t.Fatal("embedded schema sources unavailable", err)
	}
	names := regexp.MustCompile(`(?i)CREATE TABLE IF NOT EXISTS public\.((?:readmodel_|health_projection_|health_provider_)[a-z0-9_]+)`)
	delivered := map[string]bool{}
	for _, path := range sources {
		data, err := os.ReadFile(path)
		if err != nil || len(data) > 1024*1024 {
			t.Fatal("bounded schema source unavailable", path, err)
		}
		for _, match := range names.FindAllSubmatch(data, -1) {
			name := string(match[1])
			delivered[name] = true
			if !known[name] {
				t.Error("delivered model omitted from inherited statistics maintenance", name, path)
			}
		}
	}
	for name := range known {
		if !delivered[name] {
			t.Error("statistics allowlist contains an undeclared model", name)
		}
	}
}

func TestReadmodelWorkerStatisticsAdoptsGlobalLegacyAndOptionalModels(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedLegacyOverview(t, p, p.device, at.Add(time.Minute), 8192)
	drainLegacyOverview(t, p, pool)
	for range len(readmodelStatisticsParents) {
		if err := refreshReadmodelStatistics(ctx, p.admin); err != nil {
			t.Fatal("current model statistics could not advance", err)
		}
	}
	var missing int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_class c WHERE c.relnamespace='public'::regnamespace
 AND c.relkind IN ('p','r') AND c.relowner=current_user::regrole AND c.relname=ANY($1::text[])
 AND NOT EXISTS(SELECT 1 FROM milvago_storage.temporal_statistics s WHERE s.table_oid=c.oid)`, readmodelStatisticsParents).Scan(&missing); err != nil || missing != 0 {
		t.Fatal("new installed models were starved by maintenance", missing, err)
	}
	var tuples float64
	if err := p.admin.QueryRow(ctx, `SELECT reltuples FROM pg_class WHERE oid='public.readmodel_legacy_overview_rows'::regclass`).Scan(&tuples); err != nil || tuples < 2 {
		t.Fatal("populated partition parent lacks inherited row estimates", tuples, err)
	}
	for _, role := range []*pgxpool.Pool{p.a.db, pool} {
		if err := analyzeReadmodelParent(ctx, role, "readmodel_legacy_overview_rows"); err == nil {
			t.Fatal("unprivileged runtime obtained current model maintenance authority")
		}
	}
	if got := assertLegacyOverviewExact(t, p, at, at.Add(time.Hour)); got != 8192 {
		t.Fatal("maintenance changed projected or source event counts", got)
	}
}

func TestReadmodelWorkerStatisticsLeaseAndDueRecheckAvoidDuplicateSampling(t *testing.T) {
	p, _, _ := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	cfg := p.admin.Config().Copy()
	cfg.MaxConns, cfg.MinConns = 1, 0
	other, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)
	holder, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('milvago/readmodel-statistics/'||'public.readmodel_presence_days'::regclass::oid::text,0))`); err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := analyzeReadmodelParent(bounded, other, "readmodel_presence_days"); err != nil {
		t.Fatal("busy statistics lease waited or failed instead of yielding", err)
	}
	var count int
	if err := holder.QueryRow(ctx, `SELECT count(*) FROM milvago_storage.temporal_statistics WHERE table_oid='public.readmodel_presence_days'::regclass`).Scan(&count); err != nil || count != 0 {
		t.Fatal("busy lease published a false maintenance timestamp", count, err)
	}
	rollbackReadmodelWork(holder)
	if err := analyzeReadmodelParent(ctx, other, "readmodel_presence_days"); err != nil {
		t.Fatal(err)
	}
	var before, after time.Time
	if err := p.admin.QueryRow(ctx, `SELECT analyzed_at FROM milvago_storage.temporal_statistics WHERE table_oid='public.readmodel_presence_days'::regclass`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := analyzeReadmodelParentMode(ctx, other, "readmodel_presence_days", true); err != nil {
		t.Fatal(err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT analyzed_at FROM milvago_storage.temporal_statistics WHERE table_oid='public.readmodel_presence_days'::regclass`).Scan(&after); err != nil || !after.Equal(before) {
		t.Fatal("stale scheduler selection sampled an already refreshed parent", before, after, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE milvago_storage.temporal_statistics SET analyzed_at=clock_timestamp()-interval '11 minutes' WHERE table_oid='public.readmodel_presence_days'::regclass`); err != nil {
		t.Fatal(err)
	}
	if err := analyzeReadmodelParentMode(ctx, other, "readmodel_presence_days", true); err != nil {
		t.Fatal(err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT analyzed_at FROM milvago_storage.temporal_statistics WHERE table_oid='public.readmodel_presence_days'::regclass`).Scan(&after); err != nil || !after.After(before) {
		t.Fatal("expired maintenance timestamp did not advance", before, after, err)
	}
}
