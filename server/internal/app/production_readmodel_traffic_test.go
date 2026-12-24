package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type productionProjectors struct {
	ctx          context.Context
	visibility   *productionProjectionVisibility
	cancel       context.CancelFunc
	pool         *pgxpool.Pool
	done         sync.WaitGroup
	published    atomic.Int64
	failed       atomic.Int64
	warnings     productionEnduranceWarnings
	mu           sync.Mutex
	codes        map[string]int
	runtime      bool
	connections  int
	queueAgeMS   atomic.Int64
	queueSamples atomic.Int64
	queueErrors  atomic.Int64
}

func startProductionProjectors(t *testing.T, f *observabilityFixture) *productionProjectors {
	t.Helper()
	if os.Getenv("MILVAGO_PRODUCTION_REAL_PROJECTOR") == "1" {
		return startProductionRuntimeProjector(t, f)
	}
	ctx := context.Background()
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = initializeReadmodelPresence(ctx, tx, pgx.Identifier{f.a.config.RuntimeRole}.Sanitize()); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	cfg := f.admin.Config().Copy()
	cfg.MaxConns, cfg.MinConns = 2, 0
	cfg.ConnConfig.RuntimeParams["application_name"] = "milvago-fixture-projectors"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	p := &productionProjectors{ctx: ctx, cancel: cancel, pool: pool, codes: map[string]int{}, connections: 2}
	observeProductionProjectorQueue(ctx, f, p)
	t.Cleanup(func() {
		cancel()
		p.done.Wait()
		pool.Close()
	})
	for range 2 {
		p.done.Go(func() {
			for ctx.Err() == nil {
				result, err := processReadmodelBatch(ctx, pool, f.org, 32, rebuildPresenceBuckets)
				if ctx.Err() != nil {
					return
				}
				if result.Published > 0 {
					p.published.Add(int64(result.Published))
				}
				if err != nil {
					p.failed.Add(1)
					code := "other"
					var pgerr *pgconn.PgError
					if errors.As(err, &pgerr) {
						switch pgerr.Code {
						case "40P01", "55P03", "57014":
							code = pgerr.Code
						}
					}
					p.mu.Lock()
					p.codes[code]++
					p.mu.Unlock()
				}
				if result.Claimed == 0 || err != nil {
					select {
					case <-ctx.Done():
						return
					case <-time.After(5 * time.Millisecond):
					}
				}
			}
		})
	}
	return p
}

type productionProjectionWarnings struct{ failed *atomic.Int64 }

func (h productionProjectionWarnings) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelWarn
}
func (h productionProjectionWarnings) Handle(_ context.Context, _ slog.Record) error {
	h.failed.Add(1)
	return nil
}
func (h productionProjectionWarnings) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h productionProjectionWarnings) WithGroup(string) slog.Handler      { return h }

// Qualify the shipped topology separately from the older two-publisher kernel
// diagnostic: restricted login and the shipped configuration loader. The default
// uses two connections; a capacity profile can select another supported limit.
func startProductionRuntimeProjector(t *testing.T, f *observabilityFixture) *productionProjectors {
	t.Helper()
	keepPresenceCache(t)
	ctx := context.Background()
	// General mixed profiles keep their thirty-day policy. Endurance exercises
	// the maximum supported retention on the bounded physical history.
	retentionDays := 30
	if profile := os.Getenv("MILVAGO_PRODUCTION_ENDURANCE"); profile != "" {
		if _, _, valid := productionEnduranceProfile(profile); !valid {
			t.Fatal("unknown bounded endurance retention profile")
		}
		retentionDays = 1095
	}
	policyCtx, stopPolicy := context.WithTimeout(ctx, 10*time.Second)
	defer stopPolicy()
	policy, err := f.admin.Begin(policyCtx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(policy)
	if retentionDays == maxDataRetentionDays {
		// Match the application's privacy update protocol. Mature storage
		// requires the ancestor chain and an exclusive tenant barrier even
		// when the new duration is longer; keep every database guard active.
		if err := sharedBarrier(policyCtx, policy, f.org, false); err != nil {
			t.Fatal(err)
		}
		if _, err := policy.Exec(policyCtx, `SELECT pg_advisory_xact_lock(`+barrierKeySQL+`)`, f.org); err != nil {
			t.Fatal(err)
		}
	}
	var configuredRetention int
	if err := policy.QueryRow(policyCtx, `UPDATE public.settings SET retention_days=$2 WHERE organization_id=$1 RETURNING retention_days`, f.org, retentionDays).Scan(&configuredRetention); err != nil {
		t.Fatal(err)
	}
	if retentionDays == maxDataRetentionDays {
		// Exercise every business retention policy without changing collection
		// consent or replacing unrelated privacy and content configuration.
		shadow, err := f.a.readShadow(policyCtx, policy, f.org, 0)
		if err != nil {
			t.Fatal(err)
		}
		collection := shadow.Config.Collection
		collection.ContentRetentionDays = retentionDays
		collectionJSON, err := json.Marshal(collection)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := policy.Exec(policyCtx, `UPDATE public.settings SET audit_retention_days=$2 WHERE organization_id=$1`, f.org, retentionDays); err != nil {
			t.Fatal(err)
		}
		if _, err := policy.Exec(policyCtx, `INSERT INTO public.privacy_settings(organization_id,configuration)
 VALUES($1,jsonb_build_object('identity_link_days',$2::integer))
 ON CONFLICT(organization_id) DO UPDATE SET configuration=privacy_settings.configuration||excluded.configuration,revision=privacy_settings.revision+1`, f.org, retentionDays); err != nil {
			t.Fatal(err)
		}
		if _, err := policy.Exec(policyCtx, `INSERT INTO public.shadow_settings(organization_id,configuration)
 VALUES($1,jsonb_build_object('collection',$2::jsonb))
 ON CONFLICT(organization_id) DO UPDATE SET configuration=jsonb_set(shadow_settings.configuration,'{collection}',
 excluded.configuration->'collection',true),revision=shadow_settings.revision+1`, f.org, collectionJSON); err != nil {
			t.Fatal(err)
		}
		t.Logf("mixed_runtime_collection enabled=%t store_content=%t store_file_names=%t", collection.Enabled, collection.StoreContent, collection.StoreFileNames)
		var audit, content, identity int
		if err := policy.QueryRow(policyCtx, `SELECT s.audit_retention_days,
 (h.configuration#>>'{collection,content_retention_days}')::integer,
 (p.configuration->>'identity_link_days')::integer
 FROM public.settings s JOIN public.shadow_settings h USING(organization_id)
 JOIN public.privacy_settings p USING(organization_id) WHERE s.organization_id=$1`, f.org).Scan(&audit, &content, &identity); err != nil {
			t.Fatal(err)
		}
		if audit != retentionDays || content != retentionDays || identity != retentionDays {
			t.Fatal("runtime fixture did not retain every business family")
		}
		t.Logf("mixed_runtime_business_retention_days audit=%d content=%d identity=%d", audit, content, identity)
	}
	if err := policy.Commit(policyCtx); err != nil {
		t.Fatal(err)
	}
	if configuredRetention != retentionDays {
		t.Fatal("runtime fixture changed the selected retention policy")
	}
	t.Logf("mixed_runtime_retention_days=%d endurance_profile=%q", configuredRetention, os.Getenv("MILVAGO_PRODUCTION_ENDURANCE"))
	if err := initializeRuntimeReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	var migrated bool
	if err := f.admin.QueryRow(ctx, `SELECT public.readmodel_projector_ready($1)`, runtimeSchemaVersion).Scan(&migrated); err != nil || !migrated {
		t.Fatal("mixed runtime storage is not migrated", migrated, err)
	}
	f.a.config.ProjectorRole = "milvago_projector"
	dsn, err := url.Parse(f.a.config.MigrationURL)
	if err != nil {
		t.Fatal(err)
	}
	dsn.User = url.UserPassword("milvago_projector", "fixture-projector")
	t.Setenv("EDITION", Edition)
	t.Setenv("PROJECTOR_DATABASE_URL", dsn.String())
	t.Setenv("DB_PROJECTOR_ROLE", "milvago_projector")
	t.Setenv("MILVAGO_PROJECTOR_CONNECTIONS", env("MILVAGO_PRODUCTION_PROJECTOR_CONNECTIONS", "2"))
	workerConfig, err := loadProjectorConfig()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	p := &productionProjectors{ctx: ctx, cancel: cancel, codes: map[string]int{}, runtime: true, connections: workerConfig.ProjectorConnections}
	observeProductionProjectorQueue(ctx, f, p)
	t.Cleanup(func() {
		cancel()
		p.done.Wait()
		if p.visibility != nil {
			t.Logf("receipt_visibility_at_worker_shutdown=%+v", p.visibility.snapshot())
		}
	})
	p.done.Go(func() {
		err := RunReadmodelProjector(ctx, workerConfig, slog.New(productionEnduranceProjectionWarnings{projectors: p}))
		if err != nil && ctx.Err() == nil {
			p.recordRuntimeWarning(false)
		}
	})
	ready, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	for {
		var warm bool
		if retentionDays <= 31 {
			err = f.admin.QueryRow(ready, `SELECT valid_until>clock_timestamp() FROM public.readmodel_presence_snapshots WHERE organization_id=$1`, f.org).Scan(&warm)
		} else {
			// Long-retention readers do not use the bounded current snapshot.
			// Both connections exist only after the restricted worker admits its
			// storage and starts its normal and cache loops; no cache is fabricated.
			err = f.admin.QueryRow(ready, `SELECT
 coalesce(bool_or(application_name='milvago-projections'),false)
 AND coalesce(bool_or(application_name='milvago-projection-cache'),false)
 FROM pg_stat_activity WHERE datname=current_database() AND usename=$1`, workerConfig.ProjectorRole).Scan(&warm)
		}
		if err != nil {
			t.Fatal(err)
		}
		if warm {
			return p
		}
		select {
		case <-ready.Done():
			t.Fatal("restricted runtime projector did not become ready", p.failed.Load(), ready.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func productionPresenceProvider(t *testing.T, f *observabilityFixture, revision int64, excluded ...string) string {
	t.Helper()
	var raw []byte
	if err := f.admin.QueryRow(context.Background(), `SELECT content FROM detection_catalogs WHERE revision=$1`, revision).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var catalog DetectionContent
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	restrictEditionProviders(&catalog)
	covered := map[string]bool{}
	for _, domain := range excluded {
		covered[domain] = true
	}
	for _, provider := range catalog.Providers {
		for _, domain := range provider.Domains {
			covered[domain] = true
		}
	}
	for _, platform := range catalog.KnownPlatforms {
		for _, domain := range platform.Domains {
			if !covered[domain] && len(domain) <= 100 {
				return domain
			}
		}
	}
	t.Fatal("mixed presence traffic needs an actual uncovered platform in its catalog")
	return ""
}

func reconcileProductionProjectors(t *testing.T, f *observabilityFixture, p *productionProjectors, events int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := time.Now()
	var dirty, initial int
	for {
		var err error
		if dirty, err = readProductionProjectorQueueCount(ctx, f); err != nil {
			t.Fatal(err)
		}
		if initial == 0 {
			initial = dirty
		}
		visible := true
		if dirty == 0 && p.runtime {
			if p.visibility == nil {
				t.Fatal("native qualification did not start its visibility observer")
			}
			ready, err := p.visibility.finalReady(ctx, f, (events+1)/2)
			if err != nil {
				t.Fatal("final receipt visibility could not be checked")
			}
			visible = ready
		}
		if dirty == 0 && visible {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("projectors did not drain durable work within five seconds", dirty)
		case <-time.After(20 * time.Millisecond):
		}
	}
	p.cancel()
	p.done.Wait()
	visits, roots, maxLag, p99, err := readProductionProjectionFreshness(ctx, f)
	if err != nil {
		t.Fatal("projection reconciliation failed", visits, roots, err)
	}
	p.mu.Lock()
	t.Logf("shipped_runtime=%t pool=%d initial_backlog=%d drain=%s kernel_publications=%d failures_or_runtime_warnings=%d codes=%v presence=%d roots=%d latest_rebuild_minus_latest_fact_max_seconds=%.4f latest_rebuild_minus_latest_fact_p99_seconds=%.4f queue_age_max_ms=%d queue_samples=%d queue_sampling_errors=%d", p.runtime, p.connections, initial, time.Since(started), p.published.Load(), p.failed.Load(), p.codes, visits, roots, maxLag, p99, p.queueAgeMS.Load(), p.queueSamples.Load(), p.queueErrors.Load())
	p.mu.Unlock()
	fresh := maxLag < 5
	if p.runtime {
		report := p.visibility.snapshot()
		t.Logf("sampled_receipt_visibility=%+v", report)
		fresh = report.qualified()
	}
	if visits != (events+1)/2 || roots != visits || p.failed.Load() != 0 || !fresh || p.queueAgeMS.Load() >= 5000 || p.queueSamples.Load() == 0 || p.queueErrors.Load() != 0 {
		t.Error("live reconstruction lost source, failed, or exceeded five-second freshness")
	}
}

// A root is replaced after every new arrival. Comparing its latest build with
// the first event would report increasing delay even for instant publications.
// This is rebuild age, not first visibility latency: unchanged backfills can
// rebuild old facts again. Native qualification instead verifies admitted XIDs
// against the published snapshot and reads the real API during the live flow.
const productionProjectionFreshnessSQL = `WITH latest AS (
 SELECT organization_id,device_id,date_trunc('hour',occurred_at,'UTC') bucket_start,max(occurred_at) occurred_at
 FROM shadow_events WHERE organization_id=$1 GROUP BY organization_id,device_id,date_trunc('hour',occurred_at,'UTC'))
 SELECT (SELECT coalesce(sum(visits),0) FROM readmodel_presence_hours WHERE organization_id=$1),
 (SELECT coalesce(sum(source_events),0) FROM readmodel_presence_buckets WHERE organization_id=$1),
 max(extract(epoch FROM b.built_at-e.occurred_at)),percentile_cont(0.99) WITHIN GROUP(ORDER BY extract(epoch FROM b.built_at-e.occurred_at))
 FROM latest e JOIN readmodel_presence_buckets b ON b.organization_id=e.organization_id AND b.device_id=e.device_id
 AND b.bucket_start=e.bucket_start`

func observeProductionProjectorQueue(ctx context.Context, f *observabilityFixture, p *productionProjectors) {
	p.done.Go(func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			check, cancel := context.WithTimeout(ctx, 2*time.Second)
			age, err := readProductionProjectorQueueAge(check, f)
			cancel()
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				p.queueErrors.Add(1)
				continue
			}
			p.queueSamples.Add(1)
			for before := p.queueAgeMS.Load(); age > before; before = p.queueAgeMS.Load() {
				if p.queueAgeMS.CompareAndSwap(before, age) {
					break
				}
			}
		}
	})
}

func TestReadmodelWorkerProjectionFreshnessHandlesRepeatedBucket(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	// Stay in one hour without depending on the wall clock's minute boundary.
	latest := time.Now().UTC().Add(-time.Second)
	first := latest.Add(-40 * time.Second)
	if first.Truncate(time.Hour) != latest.Truncate(time.Hour) {
		first = latest.Truncate(time.Hour).Add(-time.Minute)
		latest = first.Add(40 * time.Second)
	}
	prepareFixtureFactDay(t, p.admin, first)
	seedPresenceReadmodel(t, p, first, 1, "repeat.example.invalid", "observed", "presence")
	seedPresenceReadmodel(t, p, latest, 2, "repeat.example.invalid", "observed", "presence")
	if _, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil {
		t.Fatal(err)
	}
	// Fix the fixture's publication time relative to its synthetic arrivals.
	if _, err := p.admin.Exec(ctx, `UPDATE readmodel_presence_buckets SET built_at=$2 WHERE organization_id=$1`, p.org, latest.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var visits, roots int
	var maximum, percentile float64
	if err := p.admin.QueryRow(ctx, productionProjectionFreshnessSQL, p.org).Scan(&visits, &roots, &maximum, &percentile); err != nil || visits != 2 || roots != 2 || maximum != 1 || percentile != 1 {
		t.Fatal("repeated bucket distorted latest-fact projection delay", visits, roots, maximum, percentile, err)
	}
	var old float64
	if err := p.admin.QueryRow(ctx, `SELECT max(extract(epoch FROM b.built_at-e.occurred_at)) FROM shadow_events e
 JOIN readmodel_presence_buckets b ON (b.organization_id,b.device_id,b.bucket_start)=(e.organization_id,e.device_id,date_trunc('hour',e.occurred_at,'UTC'))
 WHERE e.organization_id=$1 AND e.provider='repeat.example.invalid'`, p.org).Scan(&old); err != nil || old != 41 {
		t.Fatal("fixture does not reproduce the former freshness overestimate", old, err)
	}
}
