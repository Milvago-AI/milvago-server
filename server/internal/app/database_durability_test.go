package app

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestDatabaseDurabilityGuardKeepsTransactionsAndAutocommitsClosed(t *testing.T) {
	for _, plain := range []bool{false, true} {
		name := "standard"
		if plain {
			name = "device"
		}
		t.Run(name, func(t *testing.T) { testDatabaseDurabilityGuard(t, plain) })
	}
}

func testDatabaseDurabilityGuard(t *testing.T, plain bool) {
	p := newProjectionFixture(t)
	ctx := context.WithValue(context.Background(), partitionFreeDeviceSetupKey{}, plain)
	configuration := p.a.db.Config().ConnConfig.Copy()
	configuration.RuntimeParams["synchronous_commit"] = "off"
	configuration.RuntimeParams["Synchronous_Commit"] = "local"
	configuration.RuntimeParams["client_min_messages"] = "error"
	configuration.RuntimeParams["CLIENT_MIN_MESSAGES"] = "fatal"
	configuration.RuntimeParams["options"] = "-c synchronous_commit=off -c client_min_messages=error"
	installDatabaseDurabilityGuard(configuration)
	if _, exists := configuration.RuntimeParams["Synchronous_Commit"]; exists {
		t.Fatal("duplicate startup setting could override durable acknowledgements")
	}
	if _, exists := configuration.RuntimeParams["CLIENT_MIN_MESSAGES"]; exists {
		t.Fatal("duplicate startup setting could suppress warnings")
	}
	connection, err := pgx.ConnectConfig(ctx, configuration)
	if err != nil {
		t.Fatal(err)
	}
	var commit, messages string
	err = connection.QueryRow(ctx, `SELECT current_setting('synchronous_commit'),current_setting('client_min_messages')`).Scan(&commit, &messages)
	closeErr := connection.Close(ctx)
	if err != nil || closeErr != nil || commit != "on" || messages != "notice" {
		t.Fatal("startup options weakened commit or warning delivery", commit, messages, err, closeErr)
	}
	var original string
	if err := p.admin.QueryRow(ctx, `SELECT version FROM devices WHERE organization_id=$1 AND id=$2`, p.org, p.device).Scan(&original); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `UPDATE devices SET version='synthetic-warning-change' WHERE organization_id=$1 AND id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `DO $f$ BEGIN RAISE WARNING 'synthetic-private-notice'; END $f$`); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); !errors.Is(err, errDatabaseCommitUncertain) || strings.Contains(err.Error(), "synthetic-private-notice") {
		t.Fatal("transaction acknowledged a warning or exposed its source text", err)
	}
	var current string
	if err = p.admin.QueryRow(ctx, `SELECT version FROM devices WHERE organization_id=$1 AND id=$2`, p.org, p.device).Scan(&current); err != nil || current != original {
		t.Fatal("a pre-commit warning bypassed rollback", current, original, err)
	}
	if _, err = p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_durability_warning() RETURNS integer LANGUAGE plpgsql AS $f$
 BEGIN RAISE WARNING 'synthetic-private-notice'; RETURN 1; END $f$;
 REVOKE ALL ON FUNCTION public.synthetic_durability_warning() FROM PUBLIC;
 GRANT EXECUTE ON FUNCTION public.synthetic_durability_warning() TO `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	var value int
	if err = guardedDatabaseQueryRow(ctx, p.a.db, `SELECT public.synthetic_durability_warning()`).Scan(&value); !errors.Is(err, errDatabaseCommitUncertain) {
		t.Fatal("autocommit row acknowledged its warning", err)
	}
	if _, err = guardedDatabaseExec(ctx, p.a.db, `SELECT public.synthetic_durability_warning()`); !errors.Is(err, errDatabaseCommitUncertain) {
		t.Fatal("autocommit command acknowledged its warning", err)
	}
	// A fresh connection must retain neither warning state nor another tenant's
	// transaction. Savepoint completion must not release its parent's resource.
	healthy, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(healthy)
	child, err := healthy.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = child.Exec(ctx, `UPDATE devices SET version='synthetic-child' WHERE organization_id=$1 AND id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if err = child.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err = healthy.QueryRow(ctx, `SELECT version FROM devices WHERE organization_id=$1 AND id=$2`, p.org, p.device).Scan(&current); err != nil || current != original {
		t.Fatal("savepoint rollback lost its parent transaction", current, err)
	}
	if err = healthy.Commit(ctx); err != nil {
		t.Fatal("quarantined warning contaminated a healthy transaction", err)
	}
	response := httptest.NewRecorder()
	p.a.fail(response, errDatabaseCommitUncertain)
	if response.Code != 503 || response.Header().Get("Retry-After") != "2" || strings.Contains(response.Body.String(), "synthetic-private-notice") {
		t.Fatal("uncertain database confirmation was not retryable and redacted", response.Code)
	}
}

// This protocol control deliberately has no standby. It proves that a nil pgx
// COMMIT error alone is insufficient evidence for synchronous replication.
// Only the opt-in harness may reconfigure its disposable loopback PostgreSQL.
func TestDatabaseSynchronousCommitCancellationIsNotAReplicaAcknowledgement(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_SYNC_CANCEL") != "1" {
		t.Skip("requires the owned synchronous-replication cancellation fixture")
	}
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	controlURL := os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL")
	u, err := url.Parse(controlURL)
	if err != nil || u.Hostname() != "localhost" || u.Path != "/milvago_test" || u.User == nil || u.User.Username() != "fixture_admin" {
		t.Fatal("synchronous cancellation control is not the owned loopback fixture")
	}
	control, err := pgx.Connect(ctx, controlURL)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close(context.Background())
	var original string
	if err = control.QueryRow(ctx, `SHOW synchronous_standby_names`).Scan(&original); err != nil || original != "" {
		t.Fatal("synchronous cancellation fixture is not an unconfigured disposable cluster", err)
	}
	if _, err = control.Exec(ctx, `CREATE TABLE public.synthetic_durability_receipt(id integer PRIMARY KEY);
 GRANT SELECT,INSERT ON public.synthetic_durability_receipt TO `+pgx.Identifier{p.admin.Config().ConnConfig.User}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := control.Exec(cleanup, `ALTER SYSTEM RESET synchronous_standby_names`); err != nil {
			t.Error("could not reset the owned synchronous-replication fixture", err)
			return
		}
		if _, err := control.Exec(cleanup, `SELECT pg_reload_conf()`); err != nil {
			t.Error("could not reload the owned synchronous-replication fixture", err)
		}
	}()
	if _, err = control.Exec(ctx, `ALTER SYSTEM SET synchronous_standby_names='ANY 1 (synthetic_unavailable)'`); err != nil {
		t.Fatal(err)
	}
	if _, err = control.Exec(ctx, `SELECT pg_reload_conf()`); err != nil {
		t.Fatal(err)
	}
	for _, guarded := range []bool{false, true} {
		name := "raw-pgx"
		if guarded {
			name = "guarded-transaction"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()
			var warning atomic.Bool
			cfg := p.admin.Config().ConnConfig.Copy()
			cfg.RuntimeParams["synchronous_commit"] = "on"
			cfg.RuntimeParams["statement_timeout"] = "0"
			cfg.OnNotice = func(_ *pgconn.PgConn, notice *pgconn.Notice) {
				if notice.Severity == "WARNING" && notice.Code == "01000" && notice.Message == "canceling wait for synchronous replication due to user request" {
					warning.Store(true)
				}
			}
			if guarded {
				installDatabaseDurabilityGuard(cfg)
			}
			actor, err := pgx.ConnectConfig(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer actor.Close(context.Background())
			for {
				var configured string
				if err = actor.QueryRow(ctx, `SHOW synchronous_standby_names`).Scan(&configured); err != nil {
					t.Fatal(err)
				}
				if configured == "ANY 1 (synthetic_unavailable)" {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("owned synchronous configuration did not reload", ctx.Err())
				case <-time.After(5 * time.Millisecond):
				}
			}
			tx, err := actor.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			if guarded {
				tx = &databaseDurableTx{Tx: tx, state: connectionDurability(actor.PgConn())}
			}
			if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
				t.Fatal(err)
			}
			// The normal credential lock writes WAL even when coalescence skips a data
			// UPDATE. Check its actual COMMIT behaviour rather than assume read-only.
			if _, err = tx.Exec(ctx, `SELECT id FROM devices WHERE organization_id=$1 AND id=$2 FOR UPDATE`, p.org, p.device); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				done <- tx.Commit(ctx)
			}()
			defer func() {
				cancel()
				select {
				case <-finished:
				case <-time.After(5 * time.Second):
					t.Error("owned synchronous commit actor did not stop")
				}
			}()
			for {
				var waiting bool
				if err = control.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event='SyncRep')`, actor.PgConn().PID()).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting {
					break
				}
				select {
				case err := <-done:
					t.Fatal("row-lock commit did not enter synchronous replication wait", err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(5 * time.Millisecond):
				}
			}
			var canceled bool
			if err = control.QueryRow(ctx, `SELECT pg_cancel_backend($1)`, actor.PgConn().PID()).Scan(&canceled); err != nil || !canceled {
				t.Fatal("could not cancel the owned waiting backend", canceled, err)
			}
			select {
			case err := <-done:
				if (!guarded && err != nil) || (guarded && !errors.Is(err, errDatabaseCommitUncertain)) || !warning.Load() {
					t.Fatal("protocol control did not expose the warning-only uncertain commit", err, warning.Load())
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			t.Logf("synchronous_cancel_control guarded=%t uncertainty_warning=true standby_count=0; not a durability qualification", guarded)
		})
	}
	for index, mode := range []string{"row", "exec", "batch", "heartbeat"} {
		t.Run("guarded-autocommit-"+mode, func(t *testing.T) {
			assertSynchronousAutocommitGuard(t, ctx, control, p.admin.Config(), index+1, mode, p.org, p.device, p.a)
		})
	}
}

func assertSynchronousAutocommitGuard(t *testing.T, parent context.Context, control *pgx.Conn, config *pgxpool.Config, id int, mode, org, device string, app *App) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()
	config = config.Copy()
	config.MaxConns, config.MinConns = 1, 0
	application := "milvago-sync-autocommit-" + mode
	config.ConnConfig.RuntimeParams["application_name"] = application
	config.ConnConfig.RuntimeParams["synchronous_commit"] = "on"
	config.ConnConfig.RuntimeParams["statement_timeout"] = "0"
	installDatabaseDurabilityGuard(config.ConnConfig)
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var batcher *deviceRateBatcher
	var heartbeats *heartbeatGroup
	var digest []byte
	if mode == "batch" || mode == "heartbeat" {
		if err = control.QueryRow(ctx, `SELECT credential_hash FROM public.devices WHERE organization_id=$1 AND id=$2`, org, device).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		if mode == "batch" {
			batcher = newDeviceRateDatabaseBatcher(pool)
			defer batcher.close()
		} else {
			heartbeats = newHeartbeatGroup(&App{db: pool, config: app.config})
			defer heartbeats.dispatch.close()
		}
	}
	var configured string
	if err = pool.QueryRow(ctx, `SHOW synchronous_standby_names`).Scan(&configured); err != nil || configured != "ANY 1 (synthetic_unavailable)" {
		t.Fatal("owned autocommit connection has no synchronous wait configured", err)
	}
	done := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		if mode == "heartbeat" {
			version := "synthetic-sync-heartbeat"
			request := groupedHeartbeatRequest(heartbeats.app, ctx, org, device, digest, nil, nil, &version)
			done <- heartbeats.submit(ctx, deviceIdentified{org: org, id: device, digest: digest}, request.heartbeat.comparison, request.heartbeat.prepare)
		} else if mode == "batch" {
			_, err := batcher.submit(ctx, org, device, digest, "/v2/heartbeat")
			done <- err
		} else if mode == "row" {
			var returned int
			done <- guardedDatabaseQueryRow(ctx, pool, `INSERT INTO public.synthetic_durability_receipt VALUES($1) RETURNING id`, id).Scan(&returned)
		} else {
			_, err := guardedDatabaseExec(ctx, pool, `INSERT INTO public.synthetic_durability_receipt VALUES($1)`, id)
			done <- err
		}
	}()
	defer func() {
		cancel()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("owned autocommit actor did not stop")
		}
	}()
	var pid uint32
	for {
		err = control.QueryRow(ctx, `SELECT pid FROM pg_stat_activity WHERE application_name=$1 AND wait_event='SyncRep'`, application).Scan(&pid)
		if err == nil {
			break
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatal("autocommit did not wait for replication", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	var canceled bool
	if err = control.QueryRow(ctx, `SELECT pg_cancel_backend($1)`, pid).Scan(&canceled); err != nil || !canceled {
		t.Fatal("could not cancel owned autocommit replication wait", canceled, err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, errDatabaseCommitUncertain) {
			t.Fatal("autocommit acknowledged its locally committed but unreplicated write", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var present bool
	if mode == "heartbeat" {
		err = control.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.devices WHERE organization_id=$1 AND id=$2 AND version='synthetic-sync-heartbeat')`, org, device).Scan(&present)
	} else if mode == "batch" {
		err = control.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.device_rate_counters WHERE organization_id=$1 AND device_id=$2 AND route='/v2/heartbeat' AND hits=1)`, org, device).Scan(&present)
	} else {
		err = control.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.synthetic_durability_receipt WHERE id=$1)`, id).Scan(&present)
	}
	if err != nil || !present {
		t.Fatal("control did not establish the locally committed uncertain receipt", present, err)
	}
	var healthy int
	if err = guardedDatabaseQueryRow(ctx, pool, `SELECT 1`).Scan(&healthy); err != nil || healthy != 1 {
		t.Fatal("uncertain autocommit contaminated its replacement connection", healthy, err)
	}
}
