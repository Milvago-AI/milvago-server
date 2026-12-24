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

func TestHistoricalHealthActivationMigrationServingAndWorkerCompleteRealHTTPJobs(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	prepareHistoricalBootstrapSources(t, p)
	if err := resumeHealthStorageGroup(ctx, p.admin, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize(), 21); err != nil {
		t.Fatal(err)
	}
	config := historicalBootstrapFixtureConfig(p)
	if err := initializeHistoricalBootstrap(ctx, p.admin, config); err != nil {
		t.Fatal(err)
	}
	configureHistoricalServingFixture(t, p)
	p.a.config.HistoricalHealth = true
	if err := p.a.OpenHistoricalServing(ctx); err == nil || p.a.historicalRegistered {
		t.Fatal("health serving opened before its migration", err)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/capabilities", nil, "", nil), 404)
	config.HistoricalHealth = true
	for range 2 {
		if err := initializeHistoricalBootstrap(ctx, p.admin, config); err != nil {
			t.Fatal("health bootstrap could not install or resume", err)
		}
	}
	if err := p.a.OpenHistoricalServing(ctx); err != nil {
		t.Fatal("qualified health serving did not start", err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.roles SET permissions=ARRAY['policy.manage','history.query'] WHERE organization_id=$1 AND name='admin'`, p.org); err != nil {
		t.Fatal(err)
	}
	caps := historicalHTTPCall(p, "admin", "GET", "/api/history/capabilities", nil, "", nil)
	requireHTTP(t, caps, 200)
	var capability struct {
		Families []string `json:"families"`
	}
	if err := json.Unmarshal(caps.Body.Bytes(), &capability); err != nil || len(capability.Families) != 1 || capability.Families[0] != "health" {
		t.Fatal("policy.manage did not grant only health capability", caps.Body.String(), err)
	}
	day := historicalUTCDay(time.Now()).Add(-20 * 24 * time.Hour)
	query := historicalQuery{Version: 1, Family: "health", From: day, Until: day.Add(24 * time.Hour), Filters: historicalQueryFilters{Providers: []string{"synthetic"}, Devices: []string{p.device}}}
	event := query
	event.Family = "events"
	event.Filters = historicalQueryFilters{}
	ignored, _ := historicalAuditPrepare(t, p, event)
	unsupported := query
	unsupported.Filters.Search = "unsupported search"
	invalid, _ := json.Marshal(unsupported)
	requireHTTP(t, historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", invalid, historicalTestID(720), nil), 409)
	historicalHealthWorkerSeed(t, p, query, 270)
	wire, _ := json.Marshal(query)
	created := historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", wire, historicalTestID(721), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	lifetime, cancel := context.WithTimeout(ctx, 20*time.Second)
	completed := make(chan error, 1)
	go func() {
		completed <- RunHistoricalWorker(lifetime, Config{Role: RoleHistoricalWorker, MigrationURL: p.admin.Config().ConnConfig.ConnString(), HistoricalHealth: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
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
	t.Log("actual_historical_health_worker_http_lifecycle source_rows=270 result_pages=3 owner_connections=1 lease_attempts=1 shutdown_joined=true")
}

func TestHistoricalHealthActivationConfigIsExplicitAndRequiresJobsOnServingRoles(t *testing.T) {
	t.Setenv("MILVAGO_HISTORICAL_JOBS", "true")
	t.Setenv("HISTORICAL_JOB_RESERVATION_BYTES", "")
	t.Setenv("MILVAGO_HISTORICAL_HEALTH", "")
	api := Config{Role: RoleAPI}
	if err := loadHistoricalServingSettings(&api); err != nil || !api.HistoricalJobs || api.HistoricalHealth {
		t.Fatal("health enabled by default", err)
	}
	t.Setenv("MILVAGO_HISTORICAL_HEALTH", "true")
	api = Config{Role: RoleAPI}
	if err := loadHistoricalServingSettings(&api); err != nil || !api.HistoricalHealth {
		t.Fatal("explicit API health option not applied", err)
	}
	t.Setenv("MILVAGO_HISTORICAL_JOBS", "false")
	api = Config{Role: RoleAPI}
	if err := loadHistoricalServingSettings(&api); err == nil {
		t.Fatal("health serving accepted missing historical jobs")
	}
	t.Setenv("MILVAGO_HISTORICAL_JOBS", "true")
	t.Setenv("MILVAGO_HISTORICAL_HEALTH", "data:image/png")
	if err := loadHistoricalServingSettings(&api); err == nil {
		t.Fatal("invalid health option accepted")
	}
	t.Setenv("EDITION", Edition)
	t.Setenv("HISTORICAL_WORKER_DATABASE_URL", "postgres://fixture@localhost/milvago_test")
	t.Setenv("HISTORICAL_WORKER_DATABASE_URL_FILE", "")
	t.Setenv("HISTORICAL_ENCRYPTION_KEYS_FILE", "fixture-unused-key-path")
	t.Setenv("HISTORICAL_WORKER_EVENTS", "false")
	if _, err := loadHistoricalWorkerConfig(); err == nil {
		t.Fatal("worker accepted invalid health option")
	}
	t.Setenv("MILVAGO_HISTORICAL_HEALTH", "1")
	if worker, err := loadHistoricalWorkerConfig(); err != nil || !worker.HistoricalHealth || worker.HistoricalEvents {
		t.Fatal("health-only worker mode not loaded", err)
	}
}
