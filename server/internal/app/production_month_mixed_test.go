package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func productionMonthLoadScale(t *testing.T) int {
	t.Helper()
	switch os.Getenv("MILVAGO_PRODUCTION_MONTH_SUSTAINED") {
	case "":
		return 1
	case "1":
		return 10
	default:
		t.Fatal("unsupported bounded month traffic duration")
		return 0
	}
}

func TestReadmodelWorkerMonthFreshnessOracle(t *testing.T) {
	p, _, at := newPresenceSnapshotFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	publishFixtureSnapshot(t, p)
	if _, err := p.admin.Exec(ctx, `SET jit=on`); err != nil {
		t.Fatal(err)
	}
	eligible, invisible, valid, err := reducedMonthFreshness(ctx, p.observabilityFixture, at, snapshotFixtureHost, 0)
	if err != nil || eligible != 2 || invisible != 0 || !valid {
		t.Fatal("month freshness oracle rejected committed receipt visibility", eligible, invisible, valid, err)
	}
	if _, err = p.admin.Exec(ctx, `SELECT public.invalidate_presence_snapshot($1)`, p.org); err != nil {
		t.Fatal(err)
	}
	eligible, invisible, valid, err = reducedMonthFreshness(ctx, p.observabilityFixture, at, snapshotFixtureHost, 0)
	if err != nil || eligible != 2 || invisible != 2 || valid {
		t.Fatal("month freshness oracle accepted invalidated source visibility", eligible, invisible, valid, err)
	}
	var jit string
	if err = p.admin.QueryRow(ctx, `SHOW jit`).Scan(&jit); err != nil || jit != "on" {
		t.Fatal("freshness instrumentation changed its caller JIT setting", jit, err)
	}
}

func qualifyReducedMonthMixedReaders(t *testing.T, ctx context.Context, f *observabilityFixture, host string, visits, blocked int, credentials, devices []string, catalogue int64) {
	t.Helper()
	qualifyMonthMixedReaders(t, ctx, f, host, visits, blocked, credentials, devices, catalogue, visits)
}

func qualifyMonthMixedReaders(t *testing.T, ctx context.Context, f *observabilityFixture, host string, visits, blocked int, credentials, devices []string, catalogue int64, baselineFacts int) {
	t.Helper()
	if len(credentials) != 8000 || len(devices) != 8000 {
		t.Fatal("combined month qualification requires the complete synthetic fleet")
	}
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := f.a.effectiveShadow(ctx, tx, f.org, devices[0])
	rollbackReadmodelWork(tx)
	if err != nil {
		t.Fatal(err)
	}
	var existing, receipts int
	if err = f.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM shadow_events WHERE organization_id=$1),
 (SELECT count(*) FROM event_registry WHERE organization_id=$1)`, f.org).Scan(&existing, &receipts); err != nil || existing != baselineFacts || receipts != baselineFacts {
		t.Fatal("combined month did not retain its complete physical baseline", existing, receipts, err)
	}
	// A second catalogued platform keeps the historical result independently
	// exact while current traffic exercises the same global cache publication.
	liveProvider := productionPresenceProvider(t, f, catalogue, host)
	resetProductionPhysicalSQLProfile(t, ctx)
	scale := productionMonthLoadScale(t)
	load, cancel := context.WithTimeout(ctx, time.Duration(30*scale+25)*time.Second)
	defer cancel()
	var offered int
	var started time.Time
	var observerStop context.CancelFunc
	var observerDone <-chan struct{}
	defer func() {
		if observerStop != nil {
			observerStop()
			select {
			case <-observerDone:
			case <-time.After(5 * time.Second):
				t.Error("combined month freshness observer did not stop")
			}
		}
	}()
	t.Logf("combined_month people=100 calendar_days=30 physical_source_baseline=%d represented_visits=%d synthetic_history=%t nominal_seconds=%d peak_seconds=%d heartbeat_per_second=1600; inventory and candidate routes plus one current-inventory observer request per second", baselineFacts, visits, baselineFacts == 0, 15*scale, 15*scale)
	qualifyReducedMonthReadersDuring(t, load, f, host, visits, blocked, func(at time.Time, origin string) <-chan struct{} {
		started = at
		watch, stop := context.WithCancel(load)
		observerStop = stop
		observerDone = observeReducedMonthFreshness(t, watch, f, at, liveProvider, origin)
		done := make(chan struct{})
		go func() {
			defer close(done)
			offered = runProductionMixedFleetTraffic(t, load, f, credentials, origin, productionMixedOptions{
				PhaseTicks: 1500 * scale, StartedAt: at, ExistingFacts: existing, ExistingReceipts: receipts,
				WithOutbox: true, WithWorker: true, PresenceProvider: liveProvider,
				Catalogue: catalogue, ShadowRevision: settings.Revision,
				WithConversations: true,
			})
			// The enclosing reader fixture closes its HTTP server after this
			// channel. Finish observation while that server is still alive.
			observerStop()
			select {
			case <-observerDone:
			case <-load.Done():
				t.Error("combined month observer did not stop with live traffic")
			}
		}()
		return done
	})
	if offered != 16695*scale {
		t.Fatal("combined month did not complete its declared offered business load", offered)
	}
	// A query can exhaust the drain deadline before the select runs. On failure
	// sample only bounded queue metadata using the parent context.
	drain, stop := context.WithTimeout(load, 5*time.Second)
	defer stop()
	for {
		pending, err := reducedMonthShadowPending(drain, f)
		if err != nil {
			logReducedMonthPendingWork(t, ctx, f)
			t.Fatalf("combined month could not check its durable backlog: deadline=%t canceled=%t", errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled))
		}
		eligible, invisible, valid, err := reducedMonthFreshness(drain, f, started, liveProvider, 0)
		if err != nil {
			logReducedMonthPendingWork(t, ctx, f)
			t.Fatalf("combined month could not check its final published visibility: deadline=%t canceled=%t", errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled))
		}
		if !pending && eligible == (offered+1)/2 && invisible == 0 && valid {
			break
		}
		select {
		case <-drain.Done():
			logReducedMonthPendingWork(t, ctx, f)
			t.Fatal("combined month did not publish all accepted work within its final five-second bound", pending, eligible, invisible, valid)
		case <-time.After(20 * time.Millisecond):
		}
	}
	projected, err := reducedMonthPublishedVisits(load, f, liveProvider,
		started.UTC().Truncate(24*time.Hour), started.Add(time.Duration(30*scale)*time.Second).UTC().Truncate(24*time.Hour).Add(24*time.Hour))
	if err != nil || projected != (offered+1)/2 {
		t.Fatal("combined month lost current presence during concurrent historical reads", projected, offered, err)
	}
	assertProductionConversationCustody(t, load, f, offered/2)
	t.Logf("combined_month_complete new_facts=%d new_presence=%d heartbeat_requests=%d historical_reads=%d", offered, projected, 48000*scale, 300*scale)
}

func logReducedMonthPendingWork(t *testing.T, ctx context.Context, f *observabilityFixture) {
	t.Helper()
	metadata, err := reducedMonthPendingWork(ctx, f)
	if err != nil {
		t.Log("combined_month_pending_work metadata_unavailable")
		return
	}
	t.Logf("combined_month_pending_work metadata=%s", metadata)
}

func reducedMonthPendingWork(ctx context.Context, f *observabilityFixture) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var metadata []byte
	tx, err := productionObservationTx(ctx, f)
	if err != nil {
		return nil, err
	}
	defer rollbackReadmodelWork(tx)
	err = tx.QueryRow(ctx, `WITH sample AS MATERIALIZED (
 SELECT dirty_models,attempts,queued_at,available_at,bucket_start FROM readmodel_work
 WHERE organization_id=$1 AND family='shadow' LIMIT 5001
 ), groups AS (
 SELECT dirty_models,(attempts>0) AS retried,(available_at>statement_timestamp()) AS delayed,
 bucket_start<date_trunc('hour',statement_timestamp(),'UTC') AS historical_hour,
 count(*) AS markers,max(attempts) AS maximum_attempts,
 greatest(0,extract(epoch FROM(statement_timestamp()-min(queued_at)))*1000)::bigint AS maximum_sampled_age_ms
 FROM sample GROUP BY 1,2,3,4
 ) SELECT jsonb_build_object('sample_limit',5001,'sample_capped',(SELECT count(*)>=5001 FROM sample),
 'groups',coalesce((SELECT jsonb_agg(to_jsonb(g) ORDER BY g.dirty_models,g.retried,g.delayed,g.historical_hour) FROM groups g),'[]'::jsonb))`, f.org).Scan(&metadata)
	if err != nil {
		return nil, err
	}
	if len(metadata) > 8192 {
		return nil, errors.New("pending work diagnostic exceeds output bound")
	}
	return metadata, nil
}

func TestReadmodelWorkerMonthPendingWorkDiagnosticKeepsBoundsAndNoKeys(t *testing.T) {
	p, _ := newConversationDirectoryFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `DELETE FROM readmodel_work WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,dirty_models,queued_at,available_at,attempts)
 VALUES($1,$2,true,'shadow',date_trunc('hour',statement_timestamp(),'UTC')-interval '1 hour',1,statement_timestamp()-interval '10 seconds',statement_timestamp(),0),
 ($1,$2,true,'shadow',date_trunc('hour',statement_timestamp(),'UTC')-interval '2 hours',2,statement_timestamp()+interval '1 minute',statement_timestamp()+interval '1 minute',2)`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	type report struct {
		Limit  int  `json:"sample_limit"`
		Capped bool `json:"sample_capped"`
		Groups []struct {
			Models           int `json:"dirty_models"`
			Retried, Delayed bool
			Historical       bool `json:"historical_hour"`
			Markers          int
			Age              int64 `json:"maximum_sampled_age_ms"`
		} `json:"groups"`
	}
	read := func() report {
		t.Helper()
		var result report
		raw, err := reducedMonthPendingWork(ctx, p.observabilityFixture)
		if err != nil || json.Unmarshal(raw, &result) != nil || strings.Contains(string(raw), p.org) || strings.Contains(string(raw), p.device) {
			t.Fatal("pending diagnostic failed or exposed scope keys", err)
		}
		return result
	}
	result := read()
	if result.Limit != 5001 || result.Capped || len(result.Groups) != 2 {
		t.Fatal("small pending diagnostic changed its sample contract", result)
	}
	first, last := result.Groups[0], result.Groups[1]
	if first.Models != 1 || first.Markers != 1 || first.Retried || first.Delayed || !first.Historical || first.Age < 9000 || last.Models != 2 || last.Markers != 1 || !last.Retried || !last.Delayed || !last.Historical || last.Age != 0 {
		t.Fatal("pending diagnostic misclassified age, retry or clock state", result)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM readmodel_work WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,dirty_models)
 SELECT $1,$2,true,'shadow',date_trunc('hour',statement_timestamp(),'UTC')-n*interval '1 hour',1 FROM generate_series(1,5002) n`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	result = read()
	total := 0
	for _, group := range result.Groups {
		total += group.Markers
	}
	if !result.Capped || total != 5001 {
		t.Fatal("pending diagnostic exceeded or concealed its row sample cap", result.Capped, total)
	}
}

func reducedMonthFreshness(ctx context.Context, f *observabilityFixture, from time.Time, provider string, ageSeconds int) (eligible, invisible int, valid bool, err error) {
	tx, err := productionObservationTx(ctx, f)
	if err != nil {
		return
	}
	defer rollbackReadmodelWork(tx)
	err = tx.QueryRow(ctx, `WITH cache AS MATERIALIZED (
 SELECT source_snapshot,valid_until>clock_timestamp() AS valid FROM readmodel_presence_snapshots WHERE organization_id=$1)
 SELECT count(*)::integer,count(*) FILTER(WHERE h.source_snapshot IS NULL OR receipt.admitted_xid IS NULL OR NOT pg_visible_in_snapshot(receipt.admitted_xid,h.source_snapshot))::integer,
 coalesce((SELECT valid FROM cache),false)
 FROM shadow_events e LEFT JOIN cache h ON true
 LEFT JOIN LATERAL (SELECT r.admitted_xid FROM public.event_registry r
  WHERE r.organization_id=e.organization_id AND r.device_id=e.device_id AND r.event_id=e.id OFFSET 0) receipt ON true
 WHERE e.organization_id=$1 AND e.occurred_at>=$2 AND e.occurred_at<statement_timestamp()-$4::integer*interval '1 second'
 AND e.occurred_at>statement_timestamp()-interval '31 days'
 AND e.detector='presence' AND e.provider=$3`, pgx.QueryExecModeExec, f.org, from, provider, ageSeconds).Scan(&eligible, &invisible, &valid)
	return
}

func observeReducedMonthFreshness(t *testing.T, ctx context.Context, f *observabilityFixture, from time.Time, provider, origin string) <-chan struct{} {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		transport := &http.Transport{MaxIdleConns: 1, MaxIdleConnsPerHost: 1, MaxConnsPerHost: 1}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		samples, largest, currentReads := 0, 0, 0
		defer func() {
			t.Logf("combined_month_freshness samples=%d max_invisible_older_than_5s=%d additional_current_http_reads=%d", samples, largest, currentReads)
		}()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				eligible, invisible, valid, err := reducedMonthFreshness(ctx, f, from, provider, 5)
				if ctx.Err() != nil {
					return
				}
				samples++
				largest = max(largest, invisible)
				if err != nil || invisible != 0 || !valid {
					t.Errorf("combined month exceeded sampled current-cache freshness: invisible=%d valid=%t query_failed=%t", invisible, valid, err != nil)
					return
				}
				// These additional owner reads are measurement instrumentation,
				// separate from the 300 quota-checked reads by 100 distinct people.
				request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/api/discovery/inventory", nil)
				if err != nil {
					t.Error("could not construct current inventory observation")
					return
				}
				request.AddCookie(f.owner)
				request.Header.Set("Origin", f.a.config.AppURL)
				response, err := client.Do(request)
				if ctx.Err() != nil {
					if response != nil {
						response.Body.Close()
					}
					return
				}
				if err != nil {
					if response != nil {
						response.Body.Close()
					}
					t.Error("current inventory observation failed")
					return
				}
				raw, readErr := io.ReadAll(io.LimitReader(response.Body, 65537))
				response.Body.Close()
				if ctx.Err() != nil {
					return
				}
				var body struct {
					Items []struct {
						ID, Family   string
						Observations int
					} `json:"items"`
				}
				if readErr != nil || len(raw) > 65536 || response.StatusCode != http.StatusOK || json.Unmarshal(raw, &body) != nil {
					if response.StatusCode == http.StatusAccepted {
						logReducedMonthSnapshotState(t, ctx, f)
					}
					t.Error("current inventory observation did not return a valid ready result")
					return
				}
				observed := 0
				for _, item := range body.Items {
					if item.Family == "platform" && item.ID == provider {
						observed = item.Observations
					}
				}
				currentReads++
				if observed < eligible {
					t.Errorf("current inventory omitted source already older than five seconds: observed=%d expected_at_least=%d", observed, eligible)
					return
				}
			}
		}
	}()
	return done
}

func resetProductionPhysicalSQLProfile(t *testing.T, ctx context.Context) {
	t.Helper()
	if os.Getenv("MILVAGO_PRODUCTION_PHYSICAL_PROFILE") == "1" {
		// Bulk seed, coverage and the historical drain must not dominate the
		// diagnostic SQL totals for the subsequent concurrent traffic phase.
		profile, stop := context.WithTimeout(ctx, 5*time.Second)
		cluster, err := pgx.Connect(profile, os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL"))
		if err != nil {
			stop()
			t.Fatal("physical SQL profile fixture unavailable", err)
		}
		// Shared WAL/I/O counters do not reset per-table autovacuum statistics.
		// This connection exists only in the isolated opt-in fixture cluster.
		_, err = cluster.Exec(profile, `SELECT milvago_profile.pg_stat_statements_reset(),
 pg_catalog.pg_stat_reset_shared('wal'),pg_catalog.pg_stat_reset_shared('io'),pg_catalog.pg_stat_reset_shared('checkpointer')`)
		if err == nil && os.Getenv("MILVAGO_PRODUCTION_FUNCTION_PROFILE") == "1" {
			// Function-only reset preserves the table counters used by autovacuum.
			_, err = cluster.Exec(profile, `SELECT pg_catalog.pg_stat_reset_single_function_counters(p.oid)
 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname IN ('public','milvago_storage')`)
		}
		_ = cluster.Close(profile)
		stop()
		if err != nil {
			t.Fatal("physical SQL profile could not isolate live traffic", err)
		}
	}
}

func TestReadmodelWorkerPhysicalSQLProfileReset(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_PHYSICAL_PROFILE") != "1" {
		t.Skip("requires the isolated physical SQL profiler")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cluster, err := pgx.Connect(ctx, os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer cluster.Close(context.Background())
	if _, err = cluster.Exec(ctx, `SELECT 1 AS synthetic_physical_profile_marker`); err != nil {
		t.Fatal(err)
	}
	calls := func() int64 {
		t.Helper()
		var count int64
		if err := cluster.QueryRow(ctx, `SELECT coalesce(sum(calls),0)::bigint FROM milvago_profile.pg_stat_statements WHERE query LIKE $1`, "%synthetic_physical_profile_marker%").Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	if calls() < 1 {
		t.Fatal("physical profiler did not observe its pre-reset marker")
	}
	resetProductionPhysicalSQLProfile(t, ctx)
	if calls() != 0 {
		t.Fatal("physical profiler retained the bulk preparation interval")
	}
	if _, err = cluster.Exec(ctx, `SELECT 1 AS synthetic_physical_profile_marker`); err != nil {
		t.Fatal(err)
	}
	if calls() != 1 {
		t.Fatal("physical profiler lost post-reset live statements")
	}
}

// The observer can be cancelled while holding the only administrator
// connection. A replacement has no session tenant. Fail closed if its
// empty view could be mistaken for an empty queue or missing projections.
func TestReadmodelWorkerMonthObservationAfterReconnect(t *testing.T) {
	p, _, at := newPresenceSnapshotFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	f := p.observabilityFixture
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,dirty_models)
 VALUES($1,$2,true,'shadow',date_trunc('hour',statement_timestamp(),'UTC') - interval '72 hours',1)`, f.org, p.device); err != nil {
		t.Fatal(err)
	}
	check := func(stage string) {
		t.Helper()
		count, err := reducedMonthPublishedVisits(ctx, f, snapshotFixtureHost, at, at.Add(time.Hour))
		if err != nil || count != 2 {
			t.Error(stage, "projected visits", count, err)
		}
		pending, err := reducedMonthShadowPending(ctx, f)
		if err != nil || !pending {
			t.Error(stage, "pending work", pending, err)
		}
		raw, err := reducedMonthPendingWork(ctx, f)
		var metadata struct{ Groups []struct{ Markers int } }
		if err != nil || json.Unmarshal(raw, &metadata) != nil || len(metadata.Groups) != 1 || metadata.Groups[0].Markers != 1 {
			t.Error(stage, "pending diagnostic lost marker", err)
		}
	}
	check("before reset")
	f.admin.Reset()
	for _, scope := range []string{"", "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"} {
		if scope != "" {
			if _, err := f.admin.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, scope); err != nil {
				t.Fatal(err)
			}
		}
		check("replacement")
		var restored bool
		if err := f.admin.QueryRow(ctx, `SELECT coalesce(current_setting('milvago.organization_id',true),'')=$1
   AND NOT EXISTS(SELECT 1 FROM readmodel_work WHERE organization_id=$2)
   AND NOT EXISTS(SELECT 1 FROM readmodel_presence_hours WHERE organization_id=$2)`, scope, f.org).Scan(&restored); err != nil || !restored {
			t.Fatal("observation changed session scope or tenant isolation", err)
		}
	}
}

func reducedMonthShadowPending(ctx context.Context, f *observabilityFixture) (bool, error) {
	var pending bool
	tx, err := productionObservationTx(ctx, f)
	if err != nil {
		return false, err
	}
	defer rollbackReadmodelWork(tx)
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM readmodel_work WHERE organization_id=$1 AND family='shadow')`, f.org).Scan(&pending)
	return pending, err
}

func reducedMonthPublishedVisits(ctx context.Context, f *observabilityFixture, provider string, from, until time.Time) (int, error) {
	var projected int
	tx, err := productionObservationTx(ctx, f)
	if err != nil {
		return 0, err
	}
	defer rollbackReadmodelWork(tx)
	err = tx.QueryRow(ctx, `SELECT coalesce(sum(visits),0)::integer FROM readmodel_presence_hours
 WHERE organization_id=$1 AND provider=$2 AND bucket_start>=$3 AND bucket_start<$4`, f.org, provider, from, until).Scan(&projected)
	return projected, err
}
