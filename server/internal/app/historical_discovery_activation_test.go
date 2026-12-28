package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestHistoricalDiscoveryActivationMigrationServingAndWorkerCompleteHTTPJobs(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	prepareHistoricalBootstrapSources(t, p)
	config := historicalBootstrapFixtureConfig(p)
	if err := initializeHistoricalBootstrap(ctx, p.admin, config); err != nil {
		t.Fatal(err)
	}
	configureHistoricalServingFixture(t, p)
	p.a.config.HistoricalDiscovery = true
	workerConfig := Config{Role: RoleHistoricalWorker, MigrationURL: p.admin.Config().ConnConfig.ConnString(), HistoricalDiscovery: true}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := p.a.OpenHistoricalServing(ctx); err == nil || p.a.historicalRegistered {
		t.Fatal("Discovery API opened before its migration", err)
	}
	requireHTTP(t, historicalHTTPCall(p, "admin", "GET", "/api/history/capabilities", nil, "", nil), 404)
	startup, cancelStartup := context.WithTimeout(ctx, 10*time.Second)
	err := RunHistoricalWorker(startup, workerConfig, logger)
	cancelStartup()
	if err == nil || err.Error() != "historical worker authority or source is not ready" {
		t.Fatal("Discovery worker accepted incomplete storage", err)
	}
	config.HistoricalDiscovery = true
	for range 2 {
		if err := initializeHistoricalBootstrap(ctx, p.admin, config); err != nil {
			t.Fatal("Discovery migration could not initialize or resume", err)
		}
	}
	if err := p.a.OpenHistoricalServing(ctx); err != nil {
		t.Fatal(err)
	}
	day := historicalUTCDay(time.Now()).Add(-24 * time.Hour)
	query := historicalQuery{Version: 1, Family: "discovery", From: day, Until: day.Add(24 * time.Hour),
		Filters: historicalQueryFilters{Kinds: []string{"identified"}, Discovery: &historicalDiscoveryFilters{ApplicationID: "synthetic_app"}}}
	wire, _ := json.Marshal(query)
	setRights := func(rights []string) {
		t.Helper()
		if _, err := p.admin.Exec(ctx, `UPDATE public.roles SET permissions=$2::text[] WHERE organization_id=$1 AND name='admin'`, p.org, append([]string{"history.query"}, rights...)); err != nil {
			t.Fatal(err)
		}
	}
	capabilities := func(want []string) {
		t.Helper()
		response := historicalHTTPCall(p, "admin", "GET", "/api/history/capabilities", nil, "", nil)
		requireHTTP(t, response, 200)
		var body struct{ Families []string }
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || !slices.Equal(body.Families, want) {
			t.Fatal("unexpected Discovery capabilities", body, err)
		}
	}
	setRights([]string{"discovery.read"})
	capabilities(nil)
	requireHTTP(t, historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", wire, historicalTestID(1240), nil), 403)
	setRights([]string{"discovery.read", "devices.read"})
	capabilities([]string{"discovery"})
	unsupported := query
	unsupported.Identity = true
	bad, _ := json.Marshal(unsupported)
	requireHTTP(t, historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", bad, historicalTestID(1241), nil), 409)
	seedHistoricalDiscoveryEvents(t, p, day, 270)
	disabled := query
	disabled.Family, disabled.Filters = "events", historicalQueryFilters{}
	ignored, _ := historicalAuditPrepare(t, p, disabled)
	created := historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", wire, historicalTestID(1242), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	store, err := openHistoricalJobStorage(ctx, p.admin, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.claimForExecution(ctx, p.org, historicalTestID(1243), historicalFamilies{}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("default worker could claim Discovery", err)
	}
	lifetime, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	completed := make(chan error, 1)
	go func() { completed <- RunHistoricalWorker(lifetime, workerConfig, logger) }()
	stopped := false
	defer func() {
		cancel()
		if stopped {
			return
		}
		select {
		case err := <-completed:
			if err != nil {
				t.Error("Discovery worker failed", err)
			}
		case <-time.After(6 * time.Second):
			t.Error("Discovery worker failed to drain")
		}
	}()
	for {
		var state string
		if err = p.admin.QueryRow(lifetime, `SELECT state FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state == "complete" {
			break
		}
		if state == "failed" {
			t.Fatal("Discovery worker failed a supported request")
		}
		select {
		case err := <-completed:
			stopped = true
			t.Fatal("Discovery worker stopped early", err)
		case <-lifetime.Done():
			t.Fatal("Discovery worker exceeded its test window", lifetime.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
	var connections, attempts int
	if err = p.admin.QueryRow(lifetime, `SELECT (SELECT count(*) FROM pg_stat_activity WHERE application_name='milvago-historical-worker'),attempts
 FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&connections, &attempts); err != nil || connections != 1 || attempts != 1 {
		t.Fatal("Discovery executor exceeded connection or lease budget", connections, attempts, err)
	}
	var ignoredState string
	if err = p.admin.QueryRow(lifetime, `SELECT state,attempts FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, ignored.Job).Scan(&ignoredState, &attempts); err != nil || ignoredState != "queued" || attempts != 0 {
		t.Fatal("Discovery worker consumed an unselected family", ignoredState, attempts, err)
	}
	pagePath := "/api/history/jobs/" + id + "/pages/"
	for i, want := range []int{128, 128, 14} {
		response := historicalHTTPCall(p, "admin", "GET", pagePath+strconv.Itoa(i), nil, "", nil)
		requireHTTP(t, response, 200)
		var body struct {
			Pages int
			Items []historicalDiscoveryView
		}
		if err = json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.Pages != 3 || len(body.Items) != want || body.Items[0].ApplicationID != "synthetic_app" {
			t.Fatal("Discovery API lost page scope or typed results", i, err)
		}
	}
	setRights([]string{"discovery.read"})
	revoked := historicalHTTPCall(p, "admin", "GET", pagePath+"0", nil, "", nil)
	if revoked.Code == 200 || bytes.Contains(revoked.Body.Bytes(), []byte(`"items"`)) {
		t.Fatal("Discovery result survived loss of devices.read", revoked.Code)
	}
	cancel()
	select {
	case err = <-completed:
		stopped = true
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("Discovery worker did not join")
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE application_name='milvago-historical-worker'`).Scan(&connections); err != nil || connections != 0 {
		t.Fatal("stopped Discovery worker retained connection", connections, err)
	}
	t.Log("actual_historical_discovery_worker_http_lifecycle source_rows=270 result_pages=3 owner_connections=1 lease_attempts=1 shutdown_joined=true")
}

func TestHistoricalDiscoveryActivationConfigIsExplicit(t *testing.T) {
	t.Setenv("MILVAGO_HISTORICAL_HEALTH", "")
	t.Setenv("MILVAGO_HISTORICAL_DLP", "")
	t.Setenv("MILVAGO_HISTORICAL_JOBS", "true")
	t.Setenv("HISTORICAL_JOB_RESERVATION_BYTES", "")
	t.Setenv("MILVAGO_HISTORICAL_DISCOVERY", "")
	api := Config{Role: RoleAPI}
	if err := loadHistoricalServingSettings(&api); err != nil || !api.HistoricalJobs || api.HistoricalDiscovery {
		t.Fatal("Discovery enabled by default", err)
	}
	t.Setenv("MILVAGO_HISTORICAL_DISCOVERY", "true")
	if err := loadHistoricalServingSettings(&api); err != nil || !api.HistoricalDiscovery {
		t.Fatal("explicit API Discovery option not loaded", err)
	}
	t.Setenv("MILVAGO_HISTORICAL_JOBS", "false")
	if err := loadHistoricalServingSettings(&Config{Role: RoleAPI}); err == nil {
		t.Fatal("Discovery API accepted missing historical jobs")
	}
	t.Setenv("MILVAGO_HISTORICAL_JOBS", "true")
	t.Setenv("MILVAGO_HISTORICAL_DISCOVERY", "data:image/png")
	if err := loadHistoricalServingSettings(&Config{Role: RoleAPI}); err == nil {
		t.Fatal("Discovery API accepted malformed option")
	}
	t.Setenv("EDITION", Edition)
	t.Setenv("HISTORICAL_WORKER_DATABASE_URL", "postgres://fixture@localhost/milvago_test")
	t.Setenv("HISTORICAL_WORKER_DATABASE_URL_FILE", "")
	t.Setenv("HISTORICAL_ENCRYPTION_KEYS_FILE", "fixture-unused-key-path")
	t.Setenv("HISTORICAL_WORKER_EVENTS", "false")
	if _, err := loadHistoricalWorkerConfig(); err == nil {
		t.Fatal("Discovery worker accepted malformed option")
	}
	t.Setenv("MILVAGO_HISTORICAL_DISCOVERY", "1")
	if worker, err := loadHistoricalWorkerConfig(); err != nil || !worker.HistoricalDiscovery || worker.HistoricalEvents || worker.HistoricalHealth || worker.HistoricalDLP {
		t.Fatal("Discovery worker opt-in was not isolated", err)
	}
}
