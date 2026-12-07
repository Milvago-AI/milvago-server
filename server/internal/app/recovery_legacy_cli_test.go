package app

import (
	"context"
	"io"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestRecoveryLegacyCLIExcludesActivationDuringMigration(t *testing.T) {
	binary := recoveryMembershipBindTestBinary(t)
	p := newProjectionFixture(t)
	useRecoveryComponentDatabase(t, p.observabilityFixture)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	hold, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		closing, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		hold.Close(closing)
	}()
	transaction, err := hold.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(transaction)
	if _, err = transaction.Exec(ctx, `SELECT pg_advisory_xact_lock(726403210)`); err != nil {
		t.Fatal(err)
	}
	name := "fixture-legacy-cli-" + strings.ReplaceAll(p.org, "-", "")
	dsn, err := url.Parse(p.a.config.MigrationURL)
	if err != nil {
		t.Fatal(err)
	}
	query := dsn.Query()
	query.Set("application_name", name)
	dsn.RawQuery = query.Encode()
	child, stopChild := context.WithCancel(ctx)
	command := exec.CommandContext(child, binary)
	command.Env = []string{"MILVAGO_ROLE=migrate", "EDITION=" + Edition, "DATABASE_URL=" + p.a.config.DatabaseURL,
		"MIGRATION_DATABASE_URL=" + dsn.String(), "DB_RUNTIME_ROLE=" + p.a.config.RuntimeRole,
		"APP_URL=http://localhost:4020", "OIDC_ISSUER=" + p.a.config.Issuer, "BOOTSTRAP_EMAIL=owner@example.test",
		"CONTENT_KEYS=1:" + encodeKey(1), "MILVAGO_MCP=false"}
	command.Stdout, command.Stderr = io.Discard, io.Discard
	if err = command.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	stopped := false
	defer func() {
		stopChild()
		if !stopped {
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Error("legacy CLI did not stop")
			}
		}
	}()
	for {
		select {
		case err := <-done:
			stopped = true
			t.Fatal("native migration exited before reaching its actual SQL lock", err)
		default:
		}
		var waiting bool
		if err = p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=$1 AND wait_event_type='Lock' AND wait_event='advisory')`, name).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("native migration never reached its actual SQL lock")
		case <-time.After(5 * time.Millisecond):
		}
	}
	instance := strings.Repeat("c", 32)
	if err = initializeRecoveryJournalCheckpoint(ctx, p.admin, instance); err == nil {
		t.Fatal("real legacy migration admitted recovery activation while still running")
	}
	var absent bool
	if err = p.admin.QueryRow(ctx, `SELECT to_regclass('public.recovery_journal_checkpoint') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("blocked native migration activation published a checkpoint", err)
	}
	stopChild()
	select {
	case <-done:
		stopped = true
	case <-time.After(3 * time.Second):
		t.Fatal("native legacy process did not terminate")
	}
	rollbackReadmodelWork(transaction)
	if err = initializeRecoveryJournalCheckpoint(ctx, p.admin, instance); err != nil {
		t.Fatal("terminated legacy process retained its exclusion lease", err)
	}
}
