package app

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func ordinaryActivationPool(t *testing.T, p *projectionFixture) *pgxpool.Pool {
	t.Helper()
	pool, err := OpenRuntimeDatabase(context.Background(), Config{Role: RoleAPI, RuntimeRole: p.a.config.RuntimeRole, DatabaseURL: p.a.config.DatabaseURL})
	if err != nil {
		t.Fatal(err)
	}
	cfg := pool.Config()
	pool.Close()
	cfg.MaxConns, cfg.MinConns = 1, 0
	pool, err = pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestRecoveryActivationRejectsPreviouslyOpenOrdinaryPool(t *testing.T) {
	p := newProjectionFixture(t)
	pool := ordinaryActivationPool(t, p)
	var result int
	if err := pool.QueryRow(context.Background(), `SELECT 1`).Scan(&result); err != nil {
		t.Fatal(err)
	}
	if err := initializeRecoveryJournalCheckpoint(context.Background(), p.admin, strings.Repeat("a", 32)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := pool.QueryRow(ctx, `SELECT 1`).Scan(&result); err == nil {
		t.Fatal("ordinary pooled connection survived recovery activation without an external boot proof")
	}
}

func TestRecoveryActivationWaitsForOrdinaryBorrowToFinish(t *testing.T) {
	p := newProjectionFixture(t)
	pool := ordinaryActivationPool(t, p)
	conn, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	cfg := p.admin.Config()
	name := "fixture-activation-fence-" + strings.ReplaceAll(p.org, "-", "")
	cfg.ConnConfig.RuntimeParams["application_name"] = name
	owner, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	done := make(chan error, 1)
	go func() {
		done <- initializeRecoveryJournalCheckpoint(context.Background(), owner, strings.Repeat("b", 32))
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for {
		select {
		case err := <-done:
			t.Fatalf("recovery activation passed an existing ordinary borrow: %v", err)
		default:
		}
		var blocked bool
		if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE application_name=$1 AND wait_event_type='Lock' AND wait_event='advisory')`, name).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("activation never waited on its actual advisory lock")
		case <-time.After(5 * time.Millisecond):
		}
	}
	conn.Release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("activation stayed blocked after the ordinary borrow ended")
	}
}

func TestRecoveryActivationBorrowReleasesAfterCancelledWait(t *testing.T) {
	p := newProjectionFixture(t)
	pool := ordinaryActivationPool(t, p)
	var value int
	if err := pool.QueryRow(context.Background(), `SELECT 1`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	lock, err := p.admin.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(context.Background())
	if _, err = lock.Exec(context.Background(), recoveryActivationFenceExclusive); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if conn, err := pool.Acquire(ctx); err == nil {
		conn.Release()
		t.Fatal("ordinary borrow crossed the exclusive activation lock")
	}
	if err = lock.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	retry, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	if err = pool.QueryRow(retry, `SELECT 1`).Scan(&value); err != nil || value != 1 {
		t.Fatal("cancelled acquisition poisoned the pool", err)
	}
	if err = initializeRecoveryJournalCheckpoint(retry, p.admin, strings.Repeat("c", 32)); err != nil {
		t.Fatal("cancelled borrow retained its lock", err)
	}
}

func TestRecoveryActivationBorrowPreservesHooksAndRefusesPartialAuthority(t *testing.T) {
	p := newProjectionFixture(t)
	cfg, err := pgxpool.ParseConfig(p.a.config.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns, cfg.MinConns = 1, 0
	installDatabaseDurabilityGuard(cfg.ConnConfig)
	var connects, prepares, releases atomic.Int32
	var refuse atomic.Bool
	marker := errors.New("synthetic ordinary prepare refusal")
	cfg.AfterConnect = func(context.Context, *pgx.Conn) error { connects.Add(1); return nil }
	cfg.BeforeAcquire = func(context.Context, *pgx.Conn) bool {
		t.Error("deprecated acquire ran instead of prepare")
		return false
	}
	cfg.PrepareConn = func(context.Context, *pgx.Conn) (bool, error) {
		prepares.Add(1)
		if refuse.Load() {
			return true, marker
		}
		return true, nil
	}
	cfg.AfterRelease = func(*pgx.Conn) bool { releases.Add(1); return true }
	attachRecoveryAuthorityAbsenceGuard(cfg)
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
	for releases.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if connects.Load() != 1 || prepares.Load() != 1 || releases.Load() != 1 {
		t.Fatal("ordinary pool callbacks changed", connects.Load(), prepares.Load(), releases.Load())
	}
	refuse.Store(true)
	if conn, err := pool.Acquire(context.Background()); !errors.Is(err, marker) {
		if conn != nil {
			conn.Release()
		}
		t.Fatal("previous prepare error was lost", err)
	}
	refuse.Store(false)
	// Use the controller lock itself to detect a leaked true/error borrow.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	lock, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(context.Background())
	if _, err = lock.Exec(ctx, recoveryActivationFenceExclusive); err != nil {
		t.Fatal("prepare error leaked an activation lock", err)
	}
	if _, err = lock.Exec(ctx, `CREATE FUNCTION public.recovery_journal_boot_proof(integer) RETURNS boolean LANGUAGE sql AS 'SELECT true'`); err != nil {
		t.Fatal(err)
	}
	if err = lock.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION public.recovery_journal_boot_proof(integer)`); err != nil {
			t.Error(err)
		}
	})
	before := prepares.Load()
	if err = pool.QueryRow(context.Background(), `SELECT 1`).Scan(&value); !errors.Is(err, errRecoveryBootProof) {
		t.Fatal("warm ordinary pool accepted partial authority", err)
	}
	if prepares.Load() != before {
		t.Fatal("previous prepare ran before authority rejection")
	}
}
