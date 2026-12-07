package app

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHistoricalMaintenanceConfigurationUsesOnlyDedicatedCredential(t *testing.T) {
	t.Setenv("MILVAGO_ROLE", RoleHistoricalMaintenance)
	t.Setenv("EDITION", Edition)
	t.Setenv("HISTORICAL_MAINTENANCE_DATABASE_URL_FILE", "")
	t.Setenv("HISTORICAL_MAINTENANCE_DATABASE_URL", "postgres://synthetic:synthetic-only@127.0.0.1/synthetic")
	for _, key := range []string{"SESSION_KEY", "CONTENT_KEYS", "POLICY_SIGNING_KEY", "DATABASE_URL", "MIGRATION_DATABASE_URL", "OIDC_CLIENT_SECRET", "RECOVERY_JOURNAL_ENCRYPTION_KEYS_FILE", "HISTORICAL_ENCRYPTION_KEYS_FILE"} {
		t.Setenv(key, "invalid-unused")
	}
	cfg, err := LoadConfig()
	if err != nil || cfg.ProcessRole() != RoleHistoricalMaintenance || cfg.MigrationURL == "" || cfg.ServesAPI() || cfg.RunsMigrations() {
		t.Fatal("historical maintenance acquired serving duties", err)
	}
	if cfg.DatabaseURL != "" || cfg.Listen != "" || cfg.Issuer != "" || cfg.SessionCipher != nil || len(cfg.ContentKeys) != 0 || len(cfg.SigningKey) != 0 {
		t.Fatal("historical maintenance retained unrelated credentials")
	}
	verifyBackgroundRoleRoutes(t, RoleHistoricalMaintenance)
	file := filepath.Join(t.TempDir(), "synthetic-dsn")
	if err = os.WriteFile(file, []byte("postgres://synthetic:synthetic-only@127.0.0.1/synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HISTORICAL_MAINTENANCE_DATABASE_URL_FILE", file)
	if _, err = LoadConfig(); err == nil {
		t.Fatal("ambiguous dedicated credentials were accepted")
	}
	t.Setenv("HISTORICAL_MAINTENANCE_DATABASE_URL", "")
	if _, err = LoadConfig(); err != nil {
		t.Fatal("dedicated file credential was refused", err)
	}
	t.Setenv("HISTORICAL_MAINTENANCE_DATABASE_URL_FILE", "")
	if _, err = LoadConfig(); err == nil {
		t.Fatal("maintenance fell back to application credentials")
	}
}

func TestHistoricalMaintenanceExistingStorageOpensWithoutChangingQuota(t *testing.T) {
	f, s, _ := newHistoricalJobFixture(t)
	ctx := context.Background()
	scope, created, request := historicalTestRequest(t, f, 100)
	if err := s.create(ctx, scope, created, request, 1<<20, historicalTestQuery(created)); err != nil {
		t.Fatal(err)
	}
	opened, err := openHistoricalJobStorage(ctx, s.pool, nil)
	if err != nil {
		t.Fatal("keyless existing-storage inspection failed", err)
	}
	if count, size := historicalBudget(t, opened, f.org); count != 1 || size != 1<<20 {
		t.Fatal("inspection reset reservations", count, size)
	}
	if _, err = f.admin.Exec(ctx, `DELETE FROM public.historical_budget`); err != nil {
		t.Fatal(err)
	}
	if _, err = s.cleanup(ctx, f.org, scope.Job, f.user, true); err == nil {
		t.Fatal("cleanup accepted missing budget custody")
	}
	tx, err := tenantTx(ctx, f.admin, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var state string
	if err = tx.QueryRow(ctx, `SELECT state FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, f.org, scope.Job).Scan(&state); err != nil || state != "queued" {
		t.Fatal("failed cleanup changed job state", state, err)
	}
}

func TestHistoricalMaintenanceDoesNotInitializeMissingStorage(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	err := RunHistoricalMaintenance(ctx, Config{Role: RoleHistoricalMaintenance, MigrationURL: f.admin.Config().ConnConfig.ConnString()}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil {
		t.Fatal("maintenance initialized absent storage")
	}
	var absent bool
	if err = f.admin.QueryRow(ctx, `SELECT to_regclass('public.historical_jobs') IS NULL AND to_regclass('public.historical_pages') IS NULL AND to_regclass('public.historical_budget') IS NULL AND to_regclass('public.historical_tenants') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("maintenance created application relations", err)
	}
}

func TestHistoricalMaintenanceProcessCollectsExpiredPagesThroughOneConnection(t *testing.T) {
	f, s, _ := newHistoricalJobFixture(t)
	ctx := context.Background()
	scope, created, request := historicalTestRequest(t, f, 110)
	if err := s.create(ctx, scope, created, request, 1<<20, historicalTestQuery(created)); err != nil {
		t.Fatal(err)
	}
	lease := historicalTestID(111)
	if _, err := s.claim(ctx, f.org, lease); err != nil {
		t.Fatal(err)
	}
	scope.Purpose = "result"
	for i := range 33 {
		scope.Index = uint32(i)
		var cursor []byte
		if i < 32 {
			cursor = bytes.Repeat([]byte{51}, 40)
		}
		if err := s.appendPage(ctx, scope, lease, bytes.Repeat([]byte{50}, 40), cursor, i == 32); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := s.begin(ctx, f.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE public.historical_jobs SET created_at=created_at-interval '25 hours',expires_at=expires_at-interval '25 hours',query_from=query_from-interval '25 hours',query_until=query_until-interval '25 hours' WHERE organization_id=$1 AND job_id=$2`, f.org, scope.Job); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	lifetime, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- RunHistoricalMaintenance(lifetime, Config{Role: RoleHistoricalMaintenance, MigrationURL: f.admin.Config().ConnConfig.ConnString()}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error("maintenance cancellation failed", err)
			}
		case <-time.After(6 * time.Second):
			t.Error("maintenance did not release its connection")
		}
	}()
	for {
		var empty bool
		if err = f.admin.QueryRow(lifetime, `SELECT reserved_jobs=0 AND reserved_bytes=0 AND NOT EXISTS(SELECT 1 FROM public.historical_tenants) FROM public.historical_budget WHERE singleton`).Scan(&empty); err != nil {
			t.Fatal(err)
		}
		if empty {
			break
		}
		select {
		case <-lifetime.Done():
			t.Fatal("real maintenance did not collect expired job", lifetime.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	var connections int
	if err = f.admin.QueryRow(lifetime, `SELECT count(*) FROM pg_stat_activity WHERE application_name='milvago-historical-maintenance'`).Scan(&connections); err != nil || connections != 1 {
		t.Fatal("historical maintenance exceeded its one-connection budget", connections, err)
	}
}
