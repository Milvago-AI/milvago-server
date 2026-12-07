package app

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestRecoveryBootAuthorityCannotBeDisabledByOmittingExternalProof(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	config := Config{Role: RoleAPI, RuntimeRole: p.a.config.RuntimeRole, DatabaseURL: p.a.config.DatabaseURL}
	pool, err := OpenRuntimeDatabase(ctx, config)
	if err != nil || pool == nil {
		t.Fatal("ordinary serving database did not open before authority installation", err)
	}
	pool.Close()
	_, _, _, _, _, _ = recoveryJournalCheckpointOnFixture(t, p)
	for _, role := range []string{RoleAPI, RoleAll} {
		config.Role = role
		pool, err := OpenRuntimeDatabase(ctx, config)
		if pool != nil {
			pool.Close()
		}
		if pool != nil || !errors.Is(err, errRecoveryBootProof) {
			t.Fatal("omitted boot configuration bypassed installed authority", role, err)
		}
	}
	config.Role, config.MigrationURL = RoleAll, os.Getenv("TEST_MIGRATION_DATABASE_URL")
	pool, err = OpenDatabase(ctx, config)
	if pool != nil {
		pool.Close()
	}
	if pool != nil || !errors.Is(err, errRecoveryBootProof) {
		t.Fatal("combined serving/migration mode proceeded after recovery activation", err)
	}
}

func TestRecoveryBootAuthorityPartialFunctionActivationCannotUseLegacyServing(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.recovery_journal_boot_proof(integer)
 RETURNS boolean LANGUAGE sql AS 'SELECT true'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION public.recovery_journal_boot_proof(integer)`); err != nil {
			t.Error(err)
		}
	})
	config := Config{Role: RoleAPI, RuntimeRole: p.a.config.RuntimeRole, DatabaseURL: p.a.config.DatabaseURL}
	pool, err := OpenRuntimeDatabase(ctx, config)
	if pool != nil {
		pool.Close()
	}
	if pool != nil || !errors.Is(err, errRecoveryBootProof) {
		t.Fatal("partial authority with an unexpected ABI enabled legacy serving", err)
	}
}

func TestRecoveryBootAuthorityReconnectGuardPreservesPreviousHook(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	config, err := pgxpool.ParseConfig(p.a.config.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	config.MaxConns, config.MinConns, config.MinIdleConns = 1, 0, 0
	var calls atomic.Int32
	config.AfterConnect = func(context.Context, *pgx.Conn) error { calls.Add(1); return nil }
	attachRecoveryAuthorityAbsenceGuard(config)
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil || calls.Load() != 1 {
		t.Fatal("ordinary reconnect guard replaced its preceding hook", err)
	}
	_, _, _, _, _, _ = recoveryJournalCheckpointOnFixture(t, p)
	pool.Reset()
	attempt, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	if err := pool.Ping(attempt); err == nil || calls.Load() != 1 {
		t.Fatal("new serving connection bypassed the newly installed authority", err)
	}
}
