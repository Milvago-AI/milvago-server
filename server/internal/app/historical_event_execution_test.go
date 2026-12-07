package app

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestHistoricalWorkerExplicitEventsModeCompletesHTTPMetadataWithoutClaimingHealth(t *testing.T) {
	p, _, _, query := historicalHTTPEventFixture(t)
	ctx := context.Background()
	if err := resumeAuditStorage(ctx, p.admin, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize(), 7); err != nil {
		t.Fatal(err)
	}
	health := query
	health.Family = "health"
	health.Filters = historicalQueryFilters{}
	ignored, _ := historicalAuditPrepare(t, p, health)
	historicalEventWorkerSeed(t, p, query, 270)
	wire, _ := json.Marshal(query)
	created := historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", wire, historicalTestID(721), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	lifetime, cancel := context.WithTimeout(ctx, 20*time.Second)
	completed := make(chan error, 1)
	go func() {
		completed <- RunHistoricalWorker(lifetime, Config{Role: RoleHistoricalWorker, MigrationURL: p.admin.Config().ConnConfig.ConnString(), HistoricalEvents: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	stopped := false
	defer func() {
		cancel()
		if !stopped {
			select {
			case err := <-completed:
				if err != nil {
					t.Error("background worker failed", err)
				}
			case <-time.After(6 * time.Second):
				t.Error("worker failed to drain its owner connection")
			}
		}
	}()
	for {
		var state string
		if err := p.admin.QueryRow(lifetime, `SELECT state FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state == "complete" {
			break
		}
		if state == "failed" {
			t.Fatal("real worker failed a valid HTTP source request")
		}
		select {
		case err := <-completed:
			stopped = true
			t.Fatal("worker stopped before completing its HTTP job", err)
		case <-lifetime.Done():
			t.Fatal("worker did not finish bounded source batches", lifetime.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
	var connections, attempts int
	if err := p.admin.QueryRow(lifetime, `SELECT (SELECT count(*) FROM pg_stat_activity WHERE application_name='milvago-historical-worker'),attempts
 FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&connections, &attempts); err != nil || connections != 1 || attempts != 1 {
		t.Fatal("real executor lost its single-connection lease continuity", connections, attempts, err)
	}
	var ignoredState string
	var ignoredAttempts int
	if err := p.admin.QueryRow(lifetime, `SELECT state,attempts FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, ignored.Job).Scan(&ignoredState, &ignoredAttempts); err != nil || ignoredState != "queued" || ignoredAttempts != 0 {
		t.Fatal("metadata worker consumed an unsupported family", ignoredState, ignoredAttempts, err)
	}
	count := 0
	for page := range 3 {
		response := historicalHTTPCall(p, "admin", "GET", "/api/history/jobs/"+id+"/pages/"+string(rune('0'+page)), nil, "", nil)
		requireHTTP(t, response, 200)
		var result struct{ Items []json.RawMessage }
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		count += len(result.Items)
	}
	if count != 270 {
		t.Fatal("HTTP-to-background-to-current-renderer path lost facts", count)
	}
	cancel()
	select {
	case err := <-completed:
		stopped = true
		if err != nil {
			t.Fatal("worker stop failed", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("worker did not join before pool close")
	}
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE application_name='milvago-historical-worker'`).Scan(&connections); err != nil || connections != 0 {
		t.Fatal("worker stop retained its connection", connections, err)
	}
	t.Log("actual_historical_event_worker_http_lifecycle source_rows=270 result_pages=3 owner_connections=1 lease_attempts=1 shutdown_joined=true")
}

func TestHistoricalWorkerExplicitEventsModeDoesNotRepairUntrustedEventSource(t *testing.T) {
	p, _, _, _ := historicalHTTPEventFixture(t)
	ctx := context.Background()
	if err := resumeAuditStorage(ctx, p.admin, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize(), 7); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER FUNCTION public.register_shadow_event() SET search_path=pg_temp,pg_catalog`); err != nil {
		t.Fatal(err)
	}
	if err := RunHistoricalWorker(ctx, Config{Role: RoleHistoricalWorker, MigrationURL: p.admin.Config().ConnConfig.ConnString(), HistoricalEvents: true}, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("worker opened an untrusted event producer")
	}
	var unchanged bool
	if err := p.admin.QueryRow(ctx, `SELECT NOT proconfig @> ARRAY['search_path=pg_catalog'] FROM pg_proc WHERE oid='public.register_shadow_event()'::regprocedure`).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("worker silently repaired the untrusted source contract", unchanged, err)
	}
	var connections int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE application_name='milvago-historical-worker'`).Scan(&connections); err != nil || connections != 0 {
		t.Fatal("failed event startup retained a connection", connections, err)
	}
}
