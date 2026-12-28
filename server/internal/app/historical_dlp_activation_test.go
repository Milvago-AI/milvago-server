package app

import (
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

func TestHistoricalDLPActivationMigrationServingAndWorkerCompleteHTTPJobs(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	prepareHistoricalBootstrapSources(t, p)
	if err := resumeDLPStorage(ctx, p.admin, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize(), 7); err != nil {
		t.Fatal(err)
	}
	config := historicalBootstrapFixtureConfig(p)
	if err := initializeHistoricalBootstrap(ctx, p.admin, config); err != nil {
		t.Fatal(err)
	}
	configureHistoricalServingFixture(t, p)
	p.a.config.HistoricalDLP = true
	workerConfig := Config{Role: RoleHistoricalWorker, MigrationURL: p.admin.Config().ConnConfig.ConnString(), HistoricalDLP: true}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := p.a.OpenHistoricalServing(ctx); err == nil || p.a.historicalRegistered {
		t.Fatal("DLP API opened before its migration", err)
	}
	requireHTTP(t, historicalHTTPCall(p, "admin", "GET", "/api/history/capabilities", nil, "", nil), 404)
	startup, cancelStartup := context.WithTimeout(ctx, 10*time.Second)
	err := RunHistoricalWorker(startup, workerConfig, logger)
	cancelStartup()
	if err == nil || err.Error() != "historical worker authority or source is not ready" {
		t.Fatal("DLP worker did not refuse incomplete source", err)
	}
	config.HistoricalDLP = true
	for range 2 {
		if err := initializeHistoricalBootstrap(ctx, p.admin, config); err != nil {
			t.Fatal("DLP migration could not install or resume", err)
		}
	}
	if err := p.a.OpenHistoricalServing(ctx); err != nil {
		t.Fatal("qualified DLP serving did not open", err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.roles SET permissions=ARRAY['events.read','dlp.decisions.read','history.query'] WHERE organization_id=$1 AND name='admin'`, p.org); err != nil {
		t.Fatal(err)
	}
	caps := historicalHTTPCall(p, "admin", "GET", "/api/history/capabilities", nil, "", nil)
	requireHTTP(t, caps, 200)
	var capability struct{ Families []string }
	if err := json.Unmarshal(caps.Body.Bytes(), &capability); err != nil || !slices.Equal(capability.Families, []string{"events", "dlp"}) {
		t.Fatal("events.read did not expose the two authorized families", capability, err)
	}
	day := historicalUTCDay(time.Now()).Add(-48 * time.Hour)
	query := historicalQuery{Version: 1, Family: "dlp", From: day, Until: day.Add(24 * time.Hour),
		Filters: historicalQueryFilters{Kinds: []string{"observe"}, DLP: &historicalDLPFilters{Channel: "browser"}}}
	for i, mutate := range []func(*historicalQuery){
		func(q *historicalQuery) { q.Content = true },
		func(q *historicalQuery) { q.Identity = true },
		func(q *historicalQuery) { q.Filters.Providers = []string{"synthetic"} },
	} {
		unsupported := query
		mutate(&unsupported)
		invalid, _ := json.Marshal(unsupported)
		requireHTTP(t, historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", invalid, historicalTestID(991+i), nil), 409)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy)
 VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	historicalDLPFixtureSeed(t, p, day, 270)
	event := query
	event.Family, event.Filters = "events", historicalQueryFilters{}
	ignored, _ := historicalAuditPrepare(t, p, event)
	wire, _ := json.Marshal(query)
	created := historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", wire, historicalTestID(995), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	store, err := openHistoricalJobStorage(ctx, p.admin, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.claimForExecution(ctx, p.org, historicalTestID(996), historicalFamilies{}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("default worker could claim DLP", err)
	}

	lifetime, cancel := context.WithTimeout(ctx, 20*time.Second)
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
				t.Error("DLP worker failed", err)
			}
		case <-time.After(6 * time.Second):
			t.Error("DLP worker failed to drain")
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
			t.Fatal("DLP worker failed a supported request")
		}
		select {
		case err := <-completed:
			stopped = true
			t.Fatal("DLP worker stopped early", err)
		case <-lifetime.Done():
			t.Fatal("DLP worker did not complete in its test window", lifetime.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
	var connections, attempts int
	if err = p.admin.QueryRow(lifetime, `SELECT (SELECT count(*) FROM pg_stat_activity WHERE application_name='milvago-historical-worker'),attempts
 FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&connections, &attempts); err != nil || connections != 1 || attempts != 1 {
		t.Fatal("DLP executor exceeded its owner connection or lease budget", connections, attempts, err)
	}
	var ignoredState string
	if err = p.admin.QueryRow(lifetime, `SELECT state,attempts FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, ignored.Job).Scan(&ignoredState, &attempts); err != nil || ignoredState != "queued" || attempts != 0 {
		t.Fatal("DLP worker consumed disabled Events", ignoredState, attempts, err)
	}
	for i, want := range []int{128, 128, 14} {
		response := historicalHTTPCall(p, "admin", "GET", "/api/history/jobs/"+id+"/pages/"+strconv.Itoa(i), nil, "", nil)
		requireHTTP(t, response, 200)
		var body struct {
			Pages int
			Items []DLPDecisionView
		}
		if err = json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.Pages != 3 || len(body.Items) != want || body.Items[0].Channel != "browser" || body.Items[0].Decisions == nil {
			t.Fatal("DLP API lost page scope or typed results", i, err)
		}
	}
	cancel()
	select {
	case err = <-completed:
		stopped = true
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("DLP worker did not join")
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE application_name='milvago-historical-worker'`).Scan(&connections); err != nil || connections != 0 {
		t.Fatal("stopped DLP worker retained a connection", connections, err)
	}
	t.Log("actual_historical_dlp_worker_http_lifecycle source_rows=270 result_pages=3 owner_connections=1 lease_attempts=1 shutdown_joined=true")
}

func TestHistoricalDLPActivationConfigIsExplicit(t *testing.T) {
	t.Setenv("MILVAGO_HISTORICAL_HEALTH", "")
	t.Setenv("MILVAGO_HISTORICAL_JOBS", "true")
	t.Setenv("HISTORICAL_JOB_RESERVATION_BYTES", "")
	t.Setenv("MILVAGO_HISTORICAL_DLP", "")
	api := Config{Role: RoleAPI}
	if err := loadHistoricalServingSettings(&api); err != nil || !api.HistoricalJobs || api.HistoricalDLP {
		t.Fatal("DLP enabled by default", err)
	}
	t.Setenv("MILVAGO_HISTORICAL_DLP", "true")
	if err := loadHistoricalServingSettings(&api); err != nil || !api.HistoricalDLP {
		t.Fatal("explicit API DLP option not loaded", err)
	}
	t.Setenv("MILVAGO_HISTORICAL_JOBS", "false")
	if err := loadHistoricalServingSettings(&Config{Role: RoleAPI}); err == nil {
		t.Fatal("DLP API allowed missing historical jobs")
	}
	t.Setenv("MILVAGO_HISTORICAL_JOBS", "true")
	t.Setenv("MILVAGO_HISTORICAL_DLP", "data:image/png")
	if err := loadHistoricalServingSettings(&Config{Role: RoleAPI}); err == nil {
		t.Fatal("DLP API accepted malformed option")
	}
	t.Setenv("EDITION", Edition)
	t.Setenv("HISTORICAL_WORKER_DATABASE_URL", "postgres://fixture@localhost/milvago_test")
	t.Setenv("HISTORICAL_WORKER_DATABASE_URL_FILE", "")
	t.Setenv("HISTORICAL_ENCRYPTION_KEYS_FILE", "fixture-unused-key-path")
	t.Setenv("HISTORICAL_WORKER_EVENTS", "false")
	if _, err := loadHistoricalWorkerConfig(); err == nil {
		t.Fatal("DLP worker accepted malformed option")
	}
	t.Setenv("MILVAGO_HISTORICAL_DLP", "1")
	if worker, err := loadHistoricalWorkerConfig(); err != nil || !worker.HistoricalDLP || worker.HistoricalEvents || worker.HistoricalHealth {
		t.Fatal("DLP worker opt-in was not isolated", err)
	}
}
