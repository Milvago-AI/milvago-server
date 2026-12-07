package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestDataReadRegisteredConsoleBudgets(t *testing.T) {
	f := newObservabilityFixture(t)
	manifest := []string{}
	for _, route := range f.a.routes {
		// registeredRoute records the exact server route, including generated scopes.
		pattern := route.Pattern
		method, path, ok := strings.Cut(pattern, " ")
		if !ok || method != "GET" || !strings.HasPrefix(path, "/api/") {
			continue
		}
		r, cancel := dataReadRequest(httptest.NewRequest(method, path, nil))
		deadline, bounded := r.Context().Deadline()
		cancel()
		if !bounded || time.Until(deadline) > dataDownloadBudget {
			t.Fatalf("unbounded registered data read: %s", pattern)
		}
		manifest = append(manifest, pattern)
	}
	if len(manifest) < 50 {
		t.Fatal("runtime data-read inventory is incomplete")
	}
	sort.Strings(manifest)
	raw, _ := json.Marshal(map[string]any{"edition": Edition, "routes": manifest})
	t.Logf("registered_data_reads=%s", raw)
}

func TestDataReadHandlerCancelsSQLAndReleasesTransaction(t *testing.T) {
	f := newObservabilityFixture(t)
	entered := false
	f.a.console("GET /api/read-budget-test", permOverviewRead, func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, _ *Session) error {
		entered = true
		deadline, ok := r.Context().Deadline()
		if !ok || time.Until(deadline) > dataReadBudget {
			t.Error("handler has no read deadline")
		}
		var ignored any
		return tx.QueryRow(r.Context(), `SELECT pg_sleep(2)`).Scan(&ignored)
	})
	// Warm the session/license path before measuring cancellation inside SQL.
	requireHTTP(t, f.callAs("GET", "/api/settings", nil, f.owner, f.csrf, ""), 200)
	parent, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer stop()
	r := httptest.NewRequest("GET", "/api/read-budget-test", nil).WithContext(parent)
	r.AddCookie(f.owner)
	w := httptest.NewRecorder()
	start := time.Now()
	f.a.Handler().ServeHTTP(w, r)
	requireHTTP(t, w, 504)
	if !entered || time.Since(start) > time.Second {
		t.Fatal("read SQL did not respect the shorter caller deadline")
	}
	// pgxpool destroys a connection closed by cancellation asynchronously.
	// Allow that cleanup to complete, but fail a connection actually retained.
	cleanupDeadline := time.Now().Add(time.Second)
	for f.a.db.Stat().AcquiredConns() != 0 && time.Now().Before(cleanupDeadline) {
		time.Sleep(time.Millisecond)
	}
	if f.a.db.Stat().AcquiredConns() != 0 {
		t.Fatal("canceled read retained a pool connection after cleanup")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := f.a.db.Ping(ctx); err != nil {
		t.Fatal("canceled read retained a broken transaction or connection", err)
	}
}

func TestDataReadHandlerReportsActualTemporaryFileLimitWithoutSQLDetails(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if f.a.config.RuntimeRole != "milvago_runtime" {
		t.Fatal("resource fixture requires its isolated runtime role")
	}
	adminURL := os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL")
	if adminURL == "" {
		t.Skip("requires an isolated cluster administrator to impose the temporary-file limit")
	}
	cluster, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer cluster.Close(ctx)
	var owned bool
	if err = cluster.QueryRow(ctx, `SELECT current_database()='milvago_test' AND current_user='fixture_admin'
 AND inet_server_addr() IN ('127.0.0.1'::inet,'::1'::inet)`).Scan(&owned); err != nil || !owned {
		t.Fatal("resource test refused a non-fixture administrator", err)
	}
	if _, err := cluster.Exec(ctx, `ALTER ROLE milvago_runtime SET temp_file_limit='1024kB'`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := cluster.Exec(cleanup, `ALTER ROLE milvago_runtime RESET temp_file_limit`); err != nil {
			t.Error("fixture resource setting was not restored", err)
		}
	}()
	original := f.a.db
	pool, err := pgxpool.NewWithConfig(ctx, original.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	f.a.db = pool
	defer func() { f.a.db = original }()
	limited := false
	f.a.console("GET /api/read-capacity-test", permOverviewRead, func(_ http.ResponseWriter, r *http.Request, tx pgx.Tx, _ *Session) error {
		if _, err := tx.Exec(r.Context(), `SET LOCAL work_mem='64kB'`); err != nil {
			return err
		}
		var ignored int
		err := tx.QueryRow(r.Context(), `SELECT i FROM generate_series(1,20000) s(i) ORDER BY repeat(md5(i::text),32)`).Scan(&ignored)
		var sqlError *pgconn.PgError
		limited = errors.As(err, &sqlError) && sqlError.Code == "53400"
		return err
	})
	w := f.call("GET", "/api/read-capacity-test", nil, "")
	requireHTTP(t, w, 503)
	var body struct {
		Error string `json:"error"`
	}
	if err = json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Error != "read_capacity" || !limited {
		t.Fatal("real resource limit was not reported safely", body.Error, limited, err)
	}
	for _, private := range []string{"temp_file_limit", "SQLSTATE", "53400", "generate_series"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatal("resource refusal exposed SQL details")
		}
	}
	requireFixturePoolAcquiredConns(t, pool, 0)
	requireHTTP(t, f.call("GET", "/api/settings", nil, ""), 200)
}
