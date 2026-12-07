package app

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func servingFencePool(t *testing.T, f *bootAnchorFixture, maximum int32) *pgxpool.Pool {
	t.Helper()
	pool, err := OpenRuntimeDatabase(context.Background(), Config{Role: RoleAPI, RuntimeRole: f.p.a.config.RuntimeRole, DatabaseURL: f.p.a.config.DatabaseURL, recoveryBoot: pointerServingFenceProof(f.proof())})
	if err != nil {
		t.Fatal(err)
	}
	cfg := pool.Config()
	pool.Close()
	cfg.MaxConns, cfg.MinConns = maximum, 0
	pool, err = pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func pointerServingFenceProof(proof recoveryBootProof) *recoveryBootProof { return &proof }

func servingFenceController(t *testing.T, f *bootAnchorFixture) (*recoveryJournalPostgresTarget, string) {
	t.Helper()
	cfg := f.p.admin.Config()
	name := "fixture-serving-fence-" + strings.ReplaceAll(f.p.org, "-", "")
	cfg.ConnConfig.RuntimeParams["application_name"] = name
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	controller := *f.target
	controller.pool = pool
	controller.boot = strings.Repeat("9", 32)
	return &controller, name
}

func waitServingFenceController(t *testing.T, f *bootAnchorFixture, name string, done <-chan error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for {
		select {
		case err := <-done:
			t.Fatalf("boot transition passed a borrowed serving connection: %v", err)
		default:
		}
		var blocked bool
		if err := f.p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE application_name=$1 AND wait_event_type='Lock' AND wait_event='advisory')`, name).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("controller never reached the actual advisory fence")
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func TestRecoveryServingPoolReusedConnectionRejectsNewBoot(t *testing.T) {
	f := newBootAnchorFixture(t, true)
	pool := servingFencePool(t, f, 1)
	var pid int
	if err := pool.QueryRow(context.Background(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	controller, _ := servingFenceController(t, f)
	if _, err := controller.beginRecovery(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var value int
	if err := pool.QueryRow(ctx, `SELECT 1`).Scan(&value); err == nil {
		t.Fatal("pooled serving connection accepted a query after its boot was revoked")
	}
}

func TestRecoveryServingPoolBorrowBlocksBootChangeUntilRelease(t *testing.T) {
	f := newBootAnchorFixture(t, true)
	pool := servingFencePool(t, f, 1)
	conn, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	controller, name := servingFenceController(t, f)
	done := make(chan error, 1)
	go func() { _, err := controller.beginRecovery(context.Background()); done <- err }()
	waitServingFenceController(t, f, name, done)
	var value int
	if err = conn.QueryRow(context.Background(), `SELECT 1`).Scan(&value); err != nil || value != 1 {
		t.Fatal("existing borrowed work was interrupted", err)
	}
	conn.Release()
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("released serving connection kept the boot transition blocked")
	}
}

func TestRecoveryServingFenceAllowsConcurrentReadOnlyTransactions(t *testing.T) {
	f := newBootAnchorFixture(t, true)
	pool := servingFencePool(t, f, 2)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	first, err := pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Rollback(context.Background())
	second, err := pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal("shared serving borrows serialized ordinary readers", err)
	}
	defer second.Rollback(context.Background())
	controller, name := servingFenceController(t, f)
	done := make(chan error, 1)
	go func() { _, err := controller.beginRecovery(context.Background()); done <- err }()
	waitServingFenceController(t, f, name, done)
	if err = first.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	waitServingFenceController(t, f, name, done)
	if err = second.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("read-only borrowers leaked the recovery fence")
	}
}

func TestRecoveryServingFencePreservesPoolHooksAndReleasesAfterError(t *testing.T) {
	f := newBootAnchorFixture(t, true)
	cfg, err := pgxpool.ParseConfig(f.p.a.config.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns, cfg.MinConns = 1, 0
	installDatabaseDurabilityGuard(cfg.ConnConfig)
	var prepared, released atomic.Int32
	var fail atomic.Bool
	marker := errors.New("synthetic preparation refusal")
	cfg.BeforeAcquire = func(context.Context, *pgx.Conn) bool { t.Error("PrepareConn precedence was lost"); return false }
	cfg.PrepareConn = func(context.Context, *pgx.Conn) (bool, error) {
		prepared.Add(1)
		if fail.Load() {
			return true, marker
		}
		return true, nil
	}
	cfg.AfterRelease = func(*pgx.Conn) bool { released.Add(1); return true }
	attachRecoveryBootProof(cfg, f.p.a.config.RuntimeRole, f.proof())
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var value int
	if err = pool.QueryRow(context.Background(), `SELECT 1`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for released.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if prepared.Load() != 1 || released.Load() != 1 {
		t.Fatal("pool hooks were not preserved", prepared.Load(), released.Load())
	}
	// Cancel while the controller owns the exclusive fence. A lost lock reply
	// must not leave a reusable connection holding a session-level lock.
	controlContext, stopControl := context.WithTimeout(context.Background(), 3*time.Second)
	defer stopControl()
	control, err := f.p.admin.Begin(controlContext)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Rollback(context.Background())
	if _, err = control.Exec(controlContext, recoveryServingFenceExclusive, f.target.instance); err != nil {
		t.Fatal(err)
	}
	attempt, stopAttempt := context.WithTimeout(context.Background(), 50*time.Millisecond)
	err = pool.QueryRow(attempt, `SELECT 1`).Scan(&value)
	stopAttempt()
	if err == nil {
		t.Fatal("cancelled borrower passed an exclusive controller fence")
	}
	if err = control.Rollback(controlContext); err != nil {
		t.Fatal(err)
	}
	if err = pool.QueryRow(controlContext, `SELECT 1`).Scan(&value); err != nil {
		t.Fatal("cancelled borrow prevented the next valid request", err)
	}
	fail.Store(true)
	if err = pool.QueryRow(context.Background(), `SELECT 1`).Scan(&value); !errors.Is(err, marker) {
		t.Fatal("preparation refusal was lost", err)
	}
	controller, _ := servingFenceController(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err = controller.beginRecovery(ctx); err != nil {
		t.Fatal("refused prepare leaked a serving lock", err)
	}
}

func TestRecoveryServingFenceReusesDurableAdmissionWithoutPerBorrowWAL(t *testing.T) {
	f := newBootAnchorFixture(t, true)
	address := os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL")
	parsed, err := url.Parse(address)
	if err != nil || parsed.User == nil || parsed.User.Username() != "fixture_admin" || parsed.Path != "/milvago_test" ||
		(parsed.Hostname() != "127.0.0.1" && parsed.Hostname() != "localhost" && parsed.Hostname() != "database") {
		t.Fatal("WAL inspection requires the owned local fixture administrator")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	if _, err = admin.Exec(ctx, `CREATE EXTENSION pg_walinspect WITH SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), `DROP EXTENSION IF EXISTS pg_walinspect`); err != nil {
			t.Error(err)
		}
	})
	position := func() string {
		var value string
		if err := admin.QueryRow(ctx, `SELECT pg_current_wal_insert_lsn()::text`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	countMessages := func(start string) int64 {
		if _, err := admin.Exec(ctx, `CHECKPOINT`); err != nil {
			t.Fatal(err)
		}
		end := position()
		var count int64
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.pg_get_wal_records_info($1::pg_lsn,$2::pg_lsn) WHERE resource_manager='LogicalMessage'`, start, end).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	controlStart := position()
	if _, err = admin.Exec(ctx, `SELECT pg_logical_emit_message(false,'milvago.fixture.wal-check',''::bytea)`); err != nil {
		t.Fatal(err)
	}
	if countMessages(controlStart) < 1 {
		t.Fatal("WAL observer did not detect its control record")
	}
	admissionStart := position()
	pool := servingFencePool(t, f, 1)
	var value int
	if err = pool.QueryRow(ctx, `SELECT 1`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	if countMessages(admissionStart) < 1 {
		t.Fatal("new serving connection did not confirm its initial durability")
	}
	start := position()
	for range 8 {
		if err = pool.QueryRow(ctx, `SELECT 1`).Scan(&value); err != nil || value != 1 {
			t.Fatal("valid warm borrow failed", err)
		}
	}
	if count := countMessages(start); count != 0 {
		t.Fatalf("warm serving borrows generated %d logical WAL messages", count)
	}
}
