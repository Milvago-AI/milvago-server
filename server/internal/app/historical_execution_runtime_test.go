package app

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHistoricalWorkerConfigurationUsesOnlyDedicatedDatabaseAndHistoryKeys(t *testing.T) {
	t.Setenv("MILVAGO_ROLE", RoleHistoricalWorker)
	t.Setenv("HISTORICAL_WORKER_EVENTS", "")
	t.Setenv("EDITION", Edition)
	t.Setenv("HISTORICAL_WORKER_DATABASE_URL_FILE", "")
	t.Setenv("HISTORICAL_WORKER_DATABASE_URL", "postgres://synthetic:synthetic-only@127.0.0.1/synthetic")
	t.Setenv("HISTORICAL_ENCRYPTION_KEYS_FILE", "synthetic-worker-keys-not-read-by-config")
	for _, key := range []string{"SESSION_KEY", "CONTENT_KEYS", "POLICY_SIGNING_KEY", "DATABASE_URL", "MIGRATION_DATABASE_URL", "OIDC_CLIENT_SECRET", "RECOVERY_JOURNAL_ENCRYPTION_KEYS_FILE"} {
		t.Setenv(key, "invalid-unused")
	}
	config, err := LoadConfig()
	if err != nil || config.ProcessRole() != RoleHistoricalWorker || config.MigrationURL == "" || config.ServesAPI() || config.RunsMigrations() {
		t.Fatal("worker acquired serving or migration duties", err)
	}
	if config.DatabaseURL != "" || config.Listen != "" || config.Issuer != "" || config.ClientSecret != "" || config.SessionCipher != nil || len(config.ContentKeys) != 0 || len(config.SigningKey) != 0 {
		t.Fatal("worker retained unrelated credentials")
	}
	verifyBackgroundRoleRoutes(t, RoleHistoricalWorker)
	t.Setenv("HISTORICAL_WORKER_EVENTS", "true")
	if enabled, err := LoadConfig(); err != nil || !enabled.HistoricalEvents {
		t.Fatal("explicit event worker option was not preserved", err)
	}
	t.Setenv("HISTORICAL_WORKER_EVENTS", "data:image/png")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("malformed event worker option accepted")
	}
	t.Setenv("HISTORICAL_WORKER_EVENTS", "false")
	file := filepath.Join(t.TempDir(), "synthetic-worker-dsn")
	if err = os.WriteFile(file, []byte("postgres://synthetic:synthetic-only@127.0.0.1/synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HISTORICAL_WORKER_DATABASE_URL_FILE", file)
	if _, err = LoadConfig(); err == nil {
		t.Fatal("worker accepted ambiguous dedicated database configuration")
	}
	t.Setenv("HISTORICAL_WORKER_DATABASE_URL", "")
	if _, err = LoadConfig(); err != nil {
		t.Fatal("worker refused its dedicated file credential", err)
	}
	t.Setenv("HISTORICAL_WORKER_DATABASE_URL_FILE", "")
	if _, err = LoadConfig(); err == nil {
		t.Fatal("worker fell back to an application database")
	}
}

func TestHistoricalWorkerDoesNotInitializeMissingStorage(t *testing.T) {
	f := newObservabilityFixture(t)
	historicalAuditWorkerRing(t)
	err := RunHistoricalWorker(context.Background(), Config{Role: RoleHistoricalWorker, MigrationURL: f.admin.Config().ConnConfig.ConnString()}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil {
		t.Fatal("worker initialized absent private storage")
	}
	var absent bool
	if err = f.admin.QueryRow(context.Background(), `SELECT to_regclass('public.historical_jobs') IS NULL AND to_regclass('public.historical_budget') IS NULL AND to_regclass('public.historical_policy_epochs') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("worker startup created application relations", absent, err)
	}
}

func TestHistoricalWorkerProcessCompletesHTTPJobAndStopsThroughOneConnection(t *testing.T) {
	p, _, _, query := historicalHTTPFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.audit(organization_id,id,occurred_at,actor,action,target)
 SELECT $1,lpad(to_hex(n),32,'0')::uuid,$2,'synthetic','synthetic.historical.audit','fixture' FROM generate_series(2,270)n`, p.org, query.From.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	wire, _ := json.Marshal(query)
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(721), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	lifetime, cancel := context.WithTimeout(ctx, 20*time.Second)
	completed := make(chan error, 1)
	go func() {
		completed <- RunHistoricalWorker(lifetime, Config{Role: RoleHistoricalWorker, MigrationURL: p.admin.Config().ConnConfig.ConnString()}, slog.New(slog.NewTextHandler(io.Discard, nil)))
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
	count := 0
	for page := range 3 {
		response := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/"+string(rune('0'+page)), nil, "", nil)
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
	t.Log("actual_historical_worker_http_lifecycle source_rows=270 result_pages=3 owner_connections=1 lease_attempts=1 shutdown_joined=true")
}
