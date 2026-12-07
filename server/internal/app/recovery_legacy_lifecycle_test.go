package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestRecoveryLegacyLeaseSurvivesRuntimePoolResetAndDrainsAfterCancellation(t *testing.T) {
	p := newProjectionFixture(t)
	useRecoveryComponentDatabase(t, p.observabilityFixture)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	parent, stop := context.WithCancel(ctx)
	defer stop()
	c := p.a.config
	c.Role = RoleMigrate
	lease, err := AcquireRecoveryLegacyLease(parent, c)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	pool, err := OpenRuntimeDatabase(lease.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	pool.Reset()
	var one int
	if err = pool.QueryRow(ctx, `SELECT 1`).Scan(&one); err != nil || one != 1 {
		t.Fatal("runtime pool did not reconnect", err)
	}
	stop()
	// One full heartbeat must keep exclusion during normal process draining.
	time.Sleep(1200 * time.Millisecond)
	instance := strings.Repeat("d", 32)
	err = initializeRecoveryJournalCheckpoint(ctx, p.admin, instance)
	var pgerr *pgconn.PgError
	if !errors.As(err, &pgerr) || pgerr.Code != "55P03" {
		t.Fatal("normal cancellation or pool reset released process exclusion", err)
	}
	if lease.Err() != nil {
		t.Fatal("normal cancellation was classified as lease loss")
	}
	pool.Close()
	if err = lease.Close(); err != nil {
		t.Fatal(err)
	}
	if err = initializeRecoveryJournalCheckpoint(ctx, p.admin, instance); err != nil {
		t.Fatal("drained process kept its exclusion", err)
	}
}

func TestRecoveryLegacyLeaseLossRejectsReuse(t *testing.T) {
	p := newProjectionFixture(t)
	useRecoveryComponentDatabase(t, p.observabilityFixture)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c := p.a.config
	c.Role = RoleMigrate
	lease, err := AcquireRecoveryLegacyLease(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	var killed bool
	if err = p.admin.QueryRow(ctx, `SELECT pg_terminate_backend($1)`, lease.conn.PgConn().PID()).Scan(&killed); err != nil || !killed {
		t.Fatal("fixture could not terminate the dedicated backend", err)
	}
	select {
	case <-lease.Context().Done():
	case <-time.After(4 * time.Second):
		t.Fatal("lease loss did not cancel the process")
	}
	if !errors.Is(lease.Err(), errRecoveryLegacyLease) {
		t.Fatal("lease loss not reported", lease.Err())
	}
	pool, err := openDatabase(lease.Context(), c, 1)
	if pool != nil {
		pool.Close()
	}
	if pool != nil || !errors.Is(err, errRecoveryBootProof) {
		t.Fatal("lost lease silently reacquired during migration", err)
	}
	if err = initializeRecoveryJournalCheckpoint(ctx, p.admin, strings.Repeat("e", 32)); err != nil {
		t.Fatal("dead backend still blocked activation", err)
	}
}

func TestRecoveryLegacyLeaseRefusesForeignContextAndControlRole(t *testing.T) {
	p := newProjectionFixture(t)
	useRecoveryComponentDatabase(t, p.observabilityFixture)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c := p.a.config
	c.Role = RoleMigrate
	lease, err := AcquireRecoveryLegacyLease(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	foreign := c
	foreign.RuntimeRole = "fixture_other_runtime"
	pool, err := openDatabase(lease.Context(), foreign, 1)
	if pool != nil {
		pool.Close()
	}
	if pool != nil || !errors.Is(err, errRecoveryBootProof) {
		t.Fatal("migration reused a foreign process lease", err)
	}
	for _, role := range []string{RoleSchemaMigrate, RoleAPI, RoleRecoveryStateMigrate} {
		other := c
		other.Role = role
		invalid, err := AcquireRecoveryLegacyLease(ctx, other)
		if invalid != nil {
			invalid.Close()
		}
		if invalid != nil || !errors.Is(err, errRecoveryBootProof) {
			t.Fatal("control role admitted as legacy process", role, err)
		}
	}
	runtime := c
	runtime.MigrationURL = c.DatabaseURL
	invalid, err := AcquireRecoveryLegacyLease(ctx, runtime)
	if invalid != nil {
		invalid.Close()
	}
	if invalid != nil || !errors.Is(err, errRecoveryBootProof) {
		t.Fatal("runtime principal admitted as migration owner", err)
	}
	if err = lease.Close(); err != nil {
		t.Fatal(err)
	}
	if err = initializeRecoveryJournalCheckpoint(ctx, p.admin, strings.Repeat("f", 32)); err != nil {
		t.Fatal(err)
	}
	invalid, err = AcquireRecoveryLegacyLease(ctx, c)
	if invalid != nil {
		invalid.Close()
	}
	if invalid != nil || !errors.Is(err, errRecoveryBootProof) {
		t.Fatal("activated database admitted a new legacy process", err)
	}
}

func TestRecoveryLegacyMigrationRuntimePoolRejectsLaterActivation(t *testing.T) {
	p := newProjectionFixture(t)
	useRecoveryComponentDatabase(t, p.observabilityFixture)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := p.a.config
	c.Role = RoleMigrate
	pool, err := openDatabase(ctx, c, 1)
	if err != nil {
		t.Fatal("ordinary migration did not finish", err)
	}
	defer pool.Close()
	if err = initializeRecoveryJournalCheckpoint(ctx, p.admin, strings.Repeat("b", 32)); err != nil {
		t.Fatal("call-scoped lease was not released", err)
	}
	var one int
	if err = pool.QueryRow(ctx, `SELECT 1`).Scan(&one); !errors.Is(err, errRecoveryBootProof) {
		t.Fatal("returned migration pool admitted SQL after activation", err)
	}
}
