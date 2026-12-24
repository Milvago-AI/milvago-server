package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func presenceFragmentRowsSQL() (string, error) {
	source := strings.ReplaceAll(readmodelPresenceFragmentsSQL, "\r\n", "\n")
	_, body, found := strings.Cut(source, "RETURN QUERY WITH coverage AS MATERIALIZED (")
	body = "WITH coverage AS MATERIALIZED (" + body
	rows, _, ended := strings.Cut(body, ";\nEND $fragments$;")
	if !found || !ended || !strings.HasPrefix(rows, "WITH ") {
		return "", errors.New("private presence diagnostic query is invalid")
	}
	return rows, nil
}

// This isolates aggregate preparation cost. The day summaries are synthetic;
// it is deliberately NOT evidence of source ingestion or physical retention.
func TestProductionGlobalSnapshotPreparationCost(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_SNAPSHOT_SAMPLE") != "1" {
		t.Skip("requires the bounded aggregate preparation microbenchmark")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	f, _, _ := newProductionFleetFixture(t)
	if _, err := f.admin.Exec(ctx, `UPDATE settings SET retention_days=31 WHERE organization_id=$1`, f.org); err != nil {
		t.Fatal(err)
	}
	if err := initializeRuntimeReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	var today time.Time
	if err := f.admin.QueryRow(ctx, `SELECT date_trunc('day',clock_timestamp(),'UTC')`).Scan(&today); err != nil {
		t.Fatal(err)
	}
	const host = "synthetic-aggregate-cost.example.invalid"
	seedProductionSyntheticMonthReadmodels(t, ctx, f, host, today)
	fragmentSQL, err := presenceFragmentRowsSQL()
	if err != nil {
		t.Fatal(err)
	}
	fragmentSQL = strings.NewReplacer("=tenant", "=$1::uuid", "host=''", "$2::text=''", "=host", "=$2::text", "lower_bound", "$3::timestamptz", "upper_bound", "$4::timestamptz", ".retention_days=days", ".retention_days=$5::integer", ".retention_days<>days", ".retention_days<>$5::integer").Replace(fragmentSQL)
	logPlan := func(stage string) {
		t.Helper()
		planTx, err := f.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(planTx)
		if stage == "bulk" {
			if _, err = planTx.Exec(ctx, `SET LOCAL enable_nestloop=off; SET LOCAL enable_sort=off; SET LOCAL jit=off`); err != nil {
				t.Fatal(err)
			}
		}
		var plan []byte
		if err := planTx.QueryRow(ctx, `EXPLAIN (FORMAT JSON) `+fragmentSQL, f.org, "", today.AddDate(0, 0, -31), time.Now().UTC(), 31).Scan(&plan); err != nil {
			t.Fatal(err)
		}
		var compact strings.Builder
		for _, line := range strings.Split(string(plan), "\n") {
			compact.WriteString(strings.TrimSpace(line))
		}
		t.Logf("snapshot_plan stage=%s json=%s", stage, compact.String())
	}
	logPlan("before_statistics")
	for _, name := range readmodelStatisticsParents {
		if err := analyzeReadmodelParent(ctx, f.admin, name); err != nil {
			t.Fatal(err)
		}
	}
	stats, err := f.admin.Query(ctx, `SELECT c.relname,c.reltuples,coalesce(s.inherited,false),coalesce(s.attname,''),coalesce(s.n_distinct,0) FROM pg_class c
 LEFT JOIN pg_stats s ON s.schemaname='public' AND s.tablename=c.relname AND s.attname IN ('organization_id','device_id','bucket_start')
 WHERE c.oid IN ('public.readmodel_presence_days'::regclass,'public.readmodel_presence_day_buckets'::regclass) ORDER BY c.relname,s.attname`)
	if err != nil {
		t.Fatal(err)
	}
	for stats.Next() {
		var relation string
		var tuples float64
		var inherited bool
		var column string
		var distinct float64
		if err = stats.Scan(&relation, &tuples, &inherited, &column, &distinct); err != nil {
			stats.Close()
			t.Fatal(err)
		}
		t.Logf("snapshot_stats relation=%s tuples=%.0f inherited=%v column=%v distinct=%v", relation, tuples, inherited, column, distinct)
	}
	err = stats.Err()
	stats.Close()
	if err != nil {
		t.Fatal(err)
	}
	logPlan("after_statistics")
	logPlan("bulk")
	var functionConfig []string
	if err = f.admin.QueryRow(ctx, `SELECT proconfig FROM pg_proc WHERE oid='public.read_presence_platform_state(uuid,timestamptz,timestamptz,integer,integer,text[])'::regprocedure`).Scan(&functionConfig); err != nil {
		t.Fatal(err)
	}
	t.Logf("snapshot_cost_function_scope=%v", functionConfig)
	if err = f.admin.QueryRow(ctx, `SELECT proconfig FROM pg_proc WHERE oid='public.rebuild_presence_platform_snapshot(uuid,integer)'::regprocedure`).Scan(&functionConfig); err != nil {
		t.Fatal(err)
	}
	t.Logf("snapshot_publisher_scope=%v", functionConfig)
	for _, mode := range []string{"on", "off", "off"} {
		tx, err := f.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = boundStorageTransaction(ctx, tx); err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SELECT set_config('jit',$1,true),public.invalidate_presence_snapshot($2)`, mode, f.org); err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal(err)
		}
		// Compare scans per partition and access method, including partitions
		// reached by both boundary dates. No source data is seeded here.
		// Subtract each baseline within its own transaction. The session can
		// still have unflushed local counters from a previous measurement.
		const sourceScans = `WITH deltas AS (
 SELECT relid,seq_scan-coalesce(($1::jsonb->relid::text->>0)::bigint,0) AS seq,
 idx_scan-coalesce(($1::jsonb->relid::text->>1)::bigint,0) AS idx
 FROM pg_stat_xact_user_tables WHERE starts_with(relname,'shadow_events'))
 SELECT coalesce(jsonb_object_agg(relid,jsonb_build_array(seq,idx)),'{}')::text
 FROM deltas WHERE seq<>0 OR idx<>0`
		var before, after string
		if err = tx.QueryRow(ctx, sourceScans, "{}").Scan(&before); err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal(err)
		}
		started := time.Now()
		var ready bool
		err = tx.QueryRow(ctx, `SELECT public.rebuild_presence_platform_snapshot($1,90)`, f.org).Scan(&ready)
		elapsed := time.Since(started)
		t.Logf("snapshot_cost caller_jit=%s published=%t elapsed=%s error=%v", mode, ready, elapsed, err)
		if err != nil || !ready {
			rollbackReadmodelWork(tx)
			if mode == "off" {
				t.Fatal("bounded aggregate preparation could not publish", err)
			}
			continue
		}
		if err = tx.QueryRow(ctx, sourceScans, before).Scan(&after); err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal(err)
		}
		var visits, devices, accounts int
		var anchor time.Time
		if err = tx.QueryRow(ctx, `SELECT as_of,(payload->0->>'visits')::int,(payload->0->>'devices')::int,(payload->0->>'accounts')::int FROM readmodel_presence_snapshots WHERE organization_id=$1`, f.org).Scan(&anchor, &visits, &devices, &accounts); err != nil || visits != 1920000 || devices != 8000 || accounts != 8000 {
			rollbackReadmodelWork(tx)
			t.Fatal("aggregate preparation changed exact distinct totals", visits, devices, accounts, err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		// Thirty complete days have summaries. Only the two partial UTC days
		// lack headers and must check for late facts. Measure their indexed
		// existence checks independently in a fresh transaction.
		probe, err := f.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = boundStorageTransaction(ctx, probe); err != nil {
			rollbackReadmodelWork(probe)
			t.Fatal(err)
		}
		if err = probe.QueryRow(ctx, sourceScans, "{}").Scan(&before); err != nil {
			rollbackReadmodelWork(probe)
			t.Fatal(err)
		}
		day := anchor.UTC().Truncate(24 * time.Hour)
		for _, edge := range [][2]time.Time{{anchor.Add(-31 * 24 * time.Hour), day.Add(-30 * 24 * time.Hour)}, {day, anchor}} {
			if !edge[0].Before(edge[1]) {
				continue
			}
			var present bool
			if err = probe.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.shadow_events
 WHERE organization_id=$1 AND detector='presence' AND occurred_at>=$2 AND occurred_at<$3)`, f.org, edge[0], edge[1]).Scan(&present); err != nil || present {
				rollbackReadmodelWork(probe)
				t.Fatal("expected an empty boundary", present, err)
			}
		}
		var expected string
		err = probe.QueryRow(ctx, sourceScans, before).Scan(&expected)
		rollbackReadmodelWork(probe)
		if err != nil || expected == "{}" || after != expected {
			t.Fatal("source reads differ from empty UTC boundary probes", after, expected, err)
		}
		t.Logf("snapshot_boundary_scans=%s", after)
		if mode == "off" && elapsed >= 2*time.Second {
			t.Fatal("serial preparation cannot maintain four-second publication overlap", elapsed)
		}
	}
}

// This is a physical reduced-month cardinality simulation, not the 240-million
// fact target. Eight facts per device/day still exercise every working hour and
// every device/day summary. Message ciphertext and cold SSD I/O are not covered.
func TestProductionReducedMonthReadmodels(t *testing.T) {
	keepPresenceCache(t)
	if os.Getenv("MILVAGO_PRODUCTION_REDUCED_MONTH") != "1" {
		t.Skip("requires the single bounded 8000-device reduced-month qualification")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Minute)
	defer cancel()
	f, credentials, deviceIDs := newProductionFleetFixture(t)
	const days, devices, eventsPerDay = 30, 8000, 8
	const facts = days * devices * eventsPerDay
	var today time.Time
	if err := f.admin.QueryRow(ctx, `SELECT date_trunc('day',clock_timestamp(),'UTC')`).Scan(&today); err != nil {
		t.Fatal(err)
	}
	from := today.AddDate(0, 0, -days)
	// Cover complete UTC days regardless of the wall-clock hour of this run.
	if _, err := f.admin.Exec(ctx, `UPDATE settings SET retention_days=31 WHERE organization_id=$1`, f.org); err != nil {
		t.Fatal(err)
	}
	for day := 0; day < days; day++ {
		prepareFixtureFactDay(t, f.admin, from.AddDate(0, 0, day))
	}
	if err := initializeRuntimeReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	f.a.config.ProjectorRole = "milvago_projector"
	var revision int64
	if err := f.admin.QueryRow(ctx, `SELECT max(revision) FROM detection_catalogs`).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	host := productionPresenceProvider(t, f, revision)
	storage := "tmpfs"
	if os.Getenv("MILVAGO_PRODUCTION_DISK_MONTH") == "1" {
		storage = "owned disk volume; sampled abort bound, no hard filesystem quota"
	}
	t.Logf("reduced_month devices=%d calendar_days=%d events_per_device_day=%d physical_facts=%d; SQL seed, no encrypted message bodies, storage=%s", devices, days, eventsPerDay, facts, storage)
	seeded := time.Now()
	for offset := 0; offset < facts; offset += 500 {
		if _, err := f.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector,user_key)
 SELECT $1,('40000000-0000-4000-8000-'||lpad((((n-1)/8)%8000)::text,12,'0'))::uuid,
 ('a8000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,
 $2::timestamptz+((n-1)/64000)*interval '24 hours'+(8+(n-1)%8)*interval '1 hour',
 'navigation',$3,'browser','synthetic',CASE WHEN n%8=0 THEN 'blocked' ELSE 'observed' END,1,0,'unknown','presence',
 md5('synthetic-month-user-'||(((n-1)/8)%8000))||md5('synthetic-month-salt-'||(((n-1)/8)%8000))
 FROM generate_series($4::integer,$5::integer) s(n)`, f.org, from, host, offset+1, min(offset+500, facts)); err != nil {
			t.Fatal("reduced-month source seed failed", offset, err)
		}
		if (offset+500)%64000 == 0 {
			t.Logf("reduced_month_seed committed_facts=%d elapsed=%s", offset+500, time.Since(seeded))
		}
	}
	var source int
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM shadow_events WHERE organization_id=$1 AND detector='presence' AND provider=$2 AND occurred_at>=$3 AND occurred_at<$4`, f.org, host, from, today).Scan(&source); err != nil || source != facts {
		t.Fatal("reduced month did not contain its declared physical source", source, facts, err)
	}
	u, err := url.Parse(f.a.config.MigrationURL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("milvago_projector", "fixture-projector")
	projectorConfig := Config{Role: RoleProjector, DatabaseURL: u.String(), ProjectorRole: "milvago_projector", ProjectorConnections: 2}
	// Reuse the real restricted login for the same bounded backfill function.
	poolConfig := f.admin.Config().Copy()
	poolConfig.ConnConfig.User, poolConfig.ConnConfig.Password = "milvago_projector", "fixture-projector"
	poolConfig.MaxConns, poolConfig.MinConns = 2, 0
	projectorPool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	backfilled := time.Now()
	if os.Getenv("MILVAGO_PRODUCTION_BACKFILL_PLAN") == "1" {
		defer projectorPool.Close()
		for _, indexed := range []bool{false} {
			tx, err := tenantTx(ctx, projectorPool, f.org)
			if err != nil {
				t.Fatal(err)
			}
			if err = boundStorageTransaction(ctx, tx); err == nil && indexed {
				_, err = tx.Exec(ctx, `SET LOCAL enable_seqscan=off`)
			}
			var plan []byte
			if err == nil {
				err = tx.QueryRow(ctx, `EXPLAIN (FORMAT JSON) `+readmodelDeviceHoursQuery(false, false), f.org, today.AddDate(0, 0, -1), today, 500).Scan(&plan)
				if err == nil {
					compact := &bytes.Buffer{}
					if len(plan) > 65536 {
						t.Fatal("bounded backfill diagnostic estimate exceeded its output cap")
					}
					if err = json.Compact(compact, plan); err == nil {
						t.Logf("backfill_last_day_estimate indexed=%t plan=%s", indexed, compact.String())
					}
				}
			}
			plan = nil
			if err == nil {
				err = tx.QueryRow(ctx, `EXPLAIN (ANALYZE,BUFFERS,TIMING OFF,FORMAT JSON) `+readmodelDeviceHoursQuery(false, false), f.org, today.AddDate(0, 0, -1), today, 500).Scan(&plan)
			}
			rollbackReadmodelWork(tx)
			if len(plan) > 65536 {
				t.Fatal("bounded backfill diagnostic plan exceeded its output cap")
			}
			compact := &bytes.Buffer{}
			if len(plan) > 0 {
				if jsonErr := json.Compact(compact, plan); jsonErr != nil {
					t.Fatal(jsonErr)
				}
			}
			t.Logf("backfill_last_day_diagnostic indexed=%t error=%v plan=%s", indexed, err, compact.String())
			if err != nil {
				t.Errorf("backfill last-day plan indexed=%t failed: %v", indexed, err)
			}
		}
		return
	}
	for day := -1; day <= days; day++ {
		for {
			pass, err := conversationBackfillBatch(ctx, projectorPool, f.org, from.AddDate(0, 0, day), 500)
			if err != nil {
				projectorPool.Close()
				t.Fatal("reduced-month coverage failed", day, err)
			}
			if pass.Completed {
				break
			}
		}
	}
	projectorPool.Close()
	t.Logf("reduced_month_coverage completed_days=32 elapsed=%s", time.Since(backfilled))
	work, stop := context.WithCancel(ctx)
	finished := make(chan error, 1)
	maintenanceFinished := make(chan error, 1)
	var projectorWarnings atomic.Int64
	// Exercise the installed statistics/partition worker too. Autovacuum alone
	// cannot maintain the inherited estimates used by these parent queries.
	go func() {
		maintenanceFinished <- RunPartitionMaintenance(work, Config{Role: RolePartitions, MigrationURL: f.a.config.MigrationURL}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	go func() {
		finished <- RunReadmodelProjector(work, projectorConfig, slog.New(productionProjectionWarnings{&projectorWarnings}))
	}()
	defer func() {
		stop()
		select {
		case err := <-finished:
			if err != nil {
				t.Error("reduced-month projector exited", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("reduced-month projector did not stop")
		}
		select {
		case err := <-maintenanceFinished:
			if err != nil {
				t.Error("reduced-month storage maintenance exited", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("reduced-month storage maintenance did not stop")
		}
		if count := projectorWarnings.Load(); count != 0 {
			t.Errorf("reduced-month projector reported %d runtime warnings", count)
		}
	}()
	drained := time.Now()
	nextProgress := time.Now().Add(30 * time.Second)
	for {
		var pending bool
		if err = f.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM readmodel_work WHERE organization_id=$1 AND family='shadow')`, f.org).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		if !pending {
			break
		}
		if time.Now().After(nextProgress) {
			var failures bool
			if err = f.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM readmodel_work WHERE organization_id=$1 AND family='shadow' AND attempts>0)`, f.org).Scan(&failures); err != nil || failures {
				t.Fatal("reduced-month publisher entered retry instead of making clean progress", failures, err)
			}
			t.Logf("reduced_month_publish elapsed=%s", time.Since(drained))
			nextProgress = time.Now().Add(30 * time.Second)
		}
		select {
		case err := <-finished:
			finished <- err
			t.Fatal("reduced-month projector exited before draining", err)
		case <-ctx.Done():
			t.Fatal("reduced-month projector did not drain", ctx.Err())
		case <-time.After(time.Second):
		}
	}
	var databaseBytes, modelBytes int64
	if err = f.admin.QueryRow(ctx, `SELECT pg_database_size(current_database()),coalesce((SELECT sum(pg_total_relation_size(c.oid)) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('public','milvago_storage') AND c.relkind='r' AND c.relname LIKE 'readmodel_%'),0)::bigint`).Scan(&databaseBytes, &modelBytes); err != nil {
		t.Fatal(err)
	}
	t.Logf("reduced_month_publish drained=%s database_bytes=%d derived_bytes=%d", time.Since(drained), databaseBytes, modelBytes)
	if err = f.a.OpenServingPools(ctx); err != nil {
		t.Fatal(err)
	}
	defer f.a.CloseServingPools()
	if os.Getenv("MILVAGO_PRODUCTION_REDUCED_MONTH_MIXED") == "1" {
		qualifyReducedMonthMixedReaders(t, ctx, f, host, facts, facts/8, credentials, deviceIDs, revision)
	} else {
		qualifyReducedMonthReaders(t, ctx, f, host, facts, facts/8)
	}
}

// Draining dirty markers and publishing the first current snapshot are separate
// worker phases. Exercise the console's preparation protocol, with its own
// five-second freshness bound, before measuring 300 strictly successful reads.
func awaitReducedMonthPreparation(t *testing.T, ctx context.Context, f *observabilityFixture, client *http.Client, origin, host string, wantVisits, wantBlocked int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started, preparing := time.Now(), 0
	for {
		ready := true
		for _, path := range []string{"/api/discovery/inventory", "/api/detection/candidates"} {
			r, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			r.AddCookie(f.owner)
			r.Header.Set("Origin", f.a.config.AppURL)
			response, err := client.Do(r)
			if err != nil {
				t.Fatal("reduced-month preparation exceeded its freshness budget", err)
			}
			raw, readErr := io.ReadAll(io.LimitReader(response.Body, 65537))
			response.Body.Close()
			if readErr != nil || len(raw) > 65536 {
				t.Fatal("invalid reduced-month preparation response", readErr)
			}
			if response.StatusCode == http.StatusAccepted {
				if response.Header.Get("Retry-After") != "2" || string(raw) != "{\"preparing\":true,\"retry_after_ms\":2000}\n" {
					t.Fatal("large-fleet preparation did not preserve its polling contract")
				}
				preparing++
				ready = false
				continue
			}
			var body struct {
				Items []struct {
					ID, Family                               string
					Observations, Blocked, Devices, Accounts int
				} `json:"items"`
				Platforms []struct {
					Provider                           string
					Visits, Blocked, Devices, Accounts int
				} `json:"platforms"`
			}
			if response.StatusCode != http.StatusOK || json.Unmarshal(raw, &body) != nil {
				t.Fatal("preparation returned neither a valid current result nor its explicit pending state", response.StatusCode)
			}
			valid := false
			for _, row := range body.Items {
				if path == "/api/discovery/inventory" && row.Family == "platform" && row.ID == host {
					valid = row.Observations == wantVisits && row.Blocked == wantBlocked && row.Devices == 8000 && row.Accounts == 8000
				}
			}
			for _, row := range body.Platforms {
				if path == "/api/detection/candidates" && row.Provider == host {
					valid = row.Visits == wantVisits && row.Blocked == wantBlocked && row.Devices == 8000 && row.Accounts == 8000
				}
			}
			if !valid {
				t.Fatal("preparation exposed incomplete month counts as a ready result")
			}
		}
		if ready {
			t.Logf("reduced_month_preparation elapsed=%s responses_202=%d freshness_budget=5s", time.Since(started), preparing)
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("reduced-month preparation exceeded its five-second freshness budget")
		case <-time.After(2 * time.Second):
		}
	}
}

func qualifyReducedMonthReaders(t *testing.T, ctx context.Context, f *observabilityFixture, host string, wantVisits, wantBlocked int) {
	qualifyReducedMonthReadersDuring(t, ctx, f, host, wantVisits, wantBlocked, nil)
}

func qualifyReducedMonthReadersDuring(t *testing.T, ctx context.Context, f *observabilityFixture, host string, wantVisits, wantBlocked int, during func(time.Time, string) <-chan struct{}) {
	t.Helper()
	server := httptest.NewServer(productionReplicatedAPIHandler(t, ctx, f))
	defer server.Close()
	transport := &http.Transport{MaxIdleConns: 16, MaxIdleConnsPerHost: 16, MaxConnsPerHost: 16}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	awaitReducedMonthPreparation(t, ctx, f, client, server.URL, host, wantVisits, wantBlocked)
	const people = 100
	requests := people * 3 * productionMonthLoadScale(t)
	cookies := make([]*http.Cookie, people)
	keys := make([][]byte, people)
	for n := range people {
		var user string
		if err := f.admin.QueryRow(ctx, `INSERT INTO users(subject,email,display_name) VALUES($1,$2,'Synthetic month reader') RETURNING id`, fmt.Sprintf("synthetic-month-reader-%d", n), fmt.Sprintf("synthetic-month-reader-%d@example.test", n)).Scan(&user); err != nil {
			t.Fatal(err)
		}
		if _, err := f.admin.Exec(ctx, `INSERT INTO memberships(organization_id,user_id,role) VALUES($1,$2,'owner')`, f.org, user); err != nil {
			t.Fatal(err)
		}
		token := randomToken()
		if _, err := f.admin.Exec(ctx, `INSERT INTO sessions(token_hash,user_id,organization_id,csrf_token,encrypted_tokens,mfa,expires_at,identity_expires_at) VALUES($1,$2,$3,$4,$5,true,$6,$6)`, hash(token), user, f.org, randomToken(), []byte("synthetic-session"), time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		cookies[n] = &http.Cookie{Name: cookieName("session"), Value: token}
		keys[n] = hash("person " + user)
	}
	type job struct {
		actor int
		due   time.Time
	}
	type result struct {
		status int
		lag    time.Duration
		valid  bool
	}
	jobs := make(chan job, 32)
	results := make(chan result, requests)
	var workers sync.WaitGroup
	for range 16 {
		workers.Go(func() {
			reportedPreparation := false
			for item := range jobs {
				path := "/api/discovery/inventory"
				if item.actor%2 == 1 {
					path = "/api/detection/candidates"
				}
				r, err := http.NewRequestWithContext(ctx, "GET", server.URL+path, nil)
				if err != nil {
					results <- result{lag: time.Since(item.due)}
					continue
				}
				r.AddCookie(cookies[item.actor])
				r.Header.Set("Origin", f.a.config.AppURL)
				response, err := client.Do(r)
				out := result{}
				if err == nil {
					out.status = response.StatusCode
					raw, readErr := io.ReadAll(io.LimitReader(response.Body, 65537))
					response.Body.Close()
					if out.status == http.StatusAccepted && !reportedPreparation {
						reportedPreparation = true
						logReducedMonthSnapshotState(t, ctx, f)
					}
					var body struct {
						Items []struct {
							ID, Family                               string
							Observations, Blocked, Devices, Accounts int
						} `json:"items"`
						Platforms []struct {
							Provider                           string
							Visits, Blocked, Devices, Accounts int
						} `json:"platforms"`
					}
					if readErr == nil && len(raw) <= 65536 && json.Unmarshal(raw, &body) == nil {
						for _, row := range body.Items {
							if path == "/api/discovery/inventory" && row.Family == "platform" && row.ID == host {
								out.valid = row.Observations == wantVisits && row.Blocked == wantBlocked && row.Devices == 8000 && row.Accounts == 8000
							}
						}
						for _, row := range body.Platforms {
							if path == "/api/detection/candidates" && row.Provider == host {
								out.valid = row.Visits == wantVisits && row.Blocked == wantBlocked && row.Devices == 8000 && row.Accounts == 8000
							}
						}
					}
				}
				out.lag = time.Since(item.due)
				results <- out
			}
		})
	}
	jobsClosed := false
	defer func() {
		if !jobsClosed {
			close(jobs)
			workers.Wait()
		}
	}()
	started := time.Now()
	var loadDone <-chan struct{}
	if during != nil {
		started = started.Add(100 * time.Millisecond)
		loadDone = during(started, server.URL)
	}
	misses := 0
	var dispatchLag time.Duration
	t.Logf("reduced_month_ui_measurement_begin people=100 offered_http_per_second=10 requests=%d routes=inventory,candidates alternating_actors=true", requests)
	for n := 0; n < requests; n++ {
		due := started.Add(time.Duration(n) * 100 * time.Millisecond)
		if wait := time.Until(due); wait > 0 {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(wait):
			}
		}
		dispatchLag = max(dispatchLag, time.Since(due))
		select {
		case jobs <- job{n % people, due}:
		default:
			misses++
		}
	}
	close(jobs)
	jobsClosed = true
	workers.Wait()
	close(results)
	if loadDone != nil {
		select {
		case <-loadDone:
		case <-ctx.Done():
			t.Fatal("combined month load did not stop", ctx.Err())
		}
	}
	statuses := map[int]int{}
	var latencies []time.Duration
	invalid := 0
	for item := range results {
		statuses[item.status]++
		latencies = append(latencies, item.lag)
		if !item.valid {
			invalid++
		}
	}
	slices.Sort(latencies)
	var p95, p99 time.Duration
	if n := len(latencies); n > 0 {
		p95 = latencies[(n-1)*95/100]
		p99 = latencies[(n-1)*99/100]
	}
	var actors, hits int
	t.Logf("reduced_month_ui_measurement_end people=%d elapsed=%s statuses=%v invalid=%d client_misses=%d dispatch_lag=%s p95=%s p99=%s", people, time.Since(started), statuses, invalid, misses, dispatchLag, p95, p99)
	if err := f.admin.QueryRow(ctx, `SELECT count(DISTINCT key_hash),coalesce(sum(hits),0)::integer FROM rate_counters WHERE family=1 AND key_hash=ANY($1::bytea[])`, keys).Scan(&actors, &hits); err != nil {
		t.Fatal(err)
	}
	t.Logf("reduced_month_ui_quotas durable_actor_buckets=%d charged_requests=%d", actors, hits)
	if actors != people || hits != requests || statuses[200] != requests || invalid != 0 || misses != 0 || dispatchLag > 100*time.Millisecond || p95 >= 2*time.Second || p99 >= 5*time.Second {
		t.Error("reduced-month authenticated readers did not meet exactness, admission or latency requirements")
	}
}

func logReducedMonthSnapshotState(t *testing.T, ctx context.Context, f *observabilityFixture) {
	t.Helper()
	var state []byte
	err := f.admin.QueryRow(ctx, `SELECT jsonb_build_object(
 'age_ms',extract(epoch FROM(clock_timestamp()-h.as_of))*1000,
 'valid_for_ms',extract(epoch FROM(h.valid_until-clock_timestamp()))*1000,
 'snapshot_present',h.source_snapshot IS NOT NULL,'settings_match',h.retention_days=s.retention_days,
 'published_once',h.published_once,
 'pending_shadow_capped',(SELECT count(*) FROM (SELECT 1 FROM readmodel_work w WHERE w.organization_id=h.organization_id AND w.family='shadow' LIMIT 5001) pending),
 'identity_days',h.identity_days,'row_store',h.row_store,
 'active_work',coalesce((SELECT jsonb_agg(jsonb_build_object(
  'stage',CASE WHEN a.query LIKE '%rebuild_presence_platform_snapshot%' THEN 'snapshot'
   WHEN a.query LIKE 'WITH expiry AS%' THEN 'refresh'
   WHEN a.query LIKE '%readmodel_backfills%' THEN 'coverage'
   WHEN a.query LIKE '%readmodel_work%' THEN 'queue' ELSE 'other' END,
  'elapsed_ms',extract(epoch FROM(clock_timestamp()-a.query_start))*1000,
  'wait_type',a.wait_event_type)) FROM pg_stat_activity a
  WHERE a.application_name IN ('milvago-projections','milvago-projection-cache') AND a.state='active'),'[]'::jsonb))
 FROM readmodel_presence_snapshots h JOIN settings s ON s.organization_id=h.organization_id
 WHERE h.organization_id=$1`, f.org).Scan(&state)
	if err != nil || len(state) > 4096 {
		t.Log("reduced_month_snapshot_diagnostic unavailable")
		return
	}
	t.Logf("reduced_month_snapshot_diagnostic metadata=%s", state)
}

func seedProductionSyntheticMonthReadmodels(t *testing.T, ctx context.Context, f *observabilityFixture, host string, today time.Time) {
	t.Helper()
	seeded := time.Now()
	for day := 1; day <= 30; day++ {
		at := today.AddDate(0, 0, -day)
		seedProductionSyntheticReadmodelDay(t, ctx, f, host, at, at.Add(8*time.Hour), at.Add(15*time.Hour))
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO readmodel_backfills(organization_id,model,day,completed)
 SELECT $1,'presence_v2',($2::timestamptz-n*interval '24 hours')::date,true FROM generate_series(0,31) n`, f.org, today); err != nil {
		t.Fatal(err)
	}
	t.Logf("snapshot_cost synthetic_day_provider_rows=240000 synthetic_private_key_rows=240000 represented_visits=1920000 physical_source_not_seeded elapsed=%s", time.Since(seeded))
}

func seedProductionSyntheticReadmodelDay(t *testing.T, ctx context.Context, f *observabilityFixture, host string, at, firstSeen, lastSeen time.Time) {
	t.Helper()
	for first := 0; first < 8000; first += 500 {
		tx, err := f.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = boundStorageTransaction(ctx, tx); err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal(err)
		}
		// Each statement visits at most 500 device/day roots; privacy and
		// all native foreign keys remain enabled in this isolated fixture.
		prefix := `SELECT $1,('40000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$2::timestamptz,`
		suffix := ` FROM generate_series($4::integer,$5::integer) n WHERE $3::text<>'' AND $7::timestamptz>=$6::timestamptz`
		queries := []string{
			`INSERT INTO readmodel_presence_day_buckets(organization_id,device_id,bucket_start,retention_days,built_at,valid_until,source_events) ` + prefix + `31,clock_timestamp(),$6::timestamptz+interval '31 days',8` + suffix,
			`INSERT INTO readmodel_presence_days(organization_id,device_id,bucket_start,provider,visits,blocked,first_seen,last_seen) ` + prefix + `$3,8,1,$6::timestamptz,$7::timestamptz` + suffix,
			`INSERT INTO readmodel_presence_account_day_buckets(organization_id,device_id,bucket_start,identity_days,built_at,valid_until) ` + prefix + `90,clock_timestamp(),$7::timestamptz+interval '90 days'` + suffix,
			`INSERT INTO readmodel_presence_account_days(organization_id,device_id,bucket_start,provider,user_key,last_seen) ` + prefix + `$3,md5('synthetic-cost-key-'||n)||md5('synthetic-cost-salt-'||n),$7::timestamptz` + suffix,
		}
		for _, query := range queries {
			if _, err = tx.Exec(ctx, query, f.org, at, host, first, first+499, firstSeen, lastSeen); err != nil {
				rollbackReadmodelWork(tx)
				t.Fatal(err)
			}
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}
