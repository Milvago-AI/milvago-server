package app

import (
	"context"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newRestrictedRecoverySenderFixture(t *testing.T, p *projectionFixture) (*pgxpool.Pool, string) {
	return newRestrictedRecoverySenderPrincipal(t, p, true)
}

func newRestrictedRecoverySenderPrincipal(t *testing.T, p *projectionFixture, initialize bool) (*pgxpool.Pool, string) {
	t.Helper()
	address := os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL")
	parsed, err := url.Parse(address)
	if os.Getenv("MILVAGO_REQUIRE_INTEGRATION") != "1" || err != nil || parsed.User == nil || parsed.User.Username() != "fixture_admin" || parsed.Path != "/milvago_test" ||
		(parsed.Hostname() != "localhost" && parsed.Hostname() != "127.0.0.1" && parsed.Hostname() != "database") {
		t.Skip("requires owned disposable PostgreSQL fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, address)
	if err != nil {
		t.Fatal("owned sender administrator unavailable")
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	if _, err := admin.Exec(ctx, `CREATE ROLE milvago_recovery_sender LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT CONNECTION LIMIT 2 PASSWORD 'synthetic-recovery-sender-fixture-only'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, err := p.admin.Exec(cleanup, `DROP FUNCTION IF EXISTS public.recovery_journal_instance_matches(text)`); err != nil {
			t.Error(err)
			return
		}
		var exists bool
		if err := p.admin.QueryRow(cleanup, `SELECT to_regclass('public.recovery_journal_intents') IS NOT NULL`).Scan(&exists); err != nil {
			t.Error(err)
			return
		}
		if exists {
			if _, err := p.admin.Exec(cleanup, `REVOKE SELECT ON public.recovery_journal_intents FROM milvago_recovery_sender;
 REVOKE UPDATE(record,record_hash,sequence) ON public.recovery_journal_intents FROM milvago_recovery_sender;
 REVOKE ALL ON public.recovery_journal_profile_rejections FROM milvago_recovery_sender`); err != nil {
				t.Error(err)
				return
			}
		}
		if _, err := admin.Exec(cleanup, `REVOKE USAGE ON SCHEMA public FROM milvago_recovery_sender;
 REVOKE CONNECT ON DATABASE milvago_test FROM milvago_recovery_sender;
 DROP ROLE milvago_recovery_sender`); err != nil {
			t.Error(err)
		}
	})
	if p.admin.Config().ConnConfig.Database != "milvago_test" {
		t.Fatal("sender fixture database scope differs")
	}
	if _, err := admin.Exec(ctx, `GRANT CONNECT ON DATABASE milvago_test TO milvago_recovery_sender;
 GRANT USAGE ON SCHEMA public TO milvago_recovery_sender`); err != nil {
		t.Fatal(err)
	}
	if initialize {
		if err := initializeRecoveryJournalSenderPrivileges(ctx, p.admin); err != nil {
			t.Fatal("restricted sender grants did not initialize", err)
		}
	}
	parsed.User = url.UserPassword(recoveryJournalSenderRole, "synthetic-recovery-sender-fixture-only")
	cfg, err := pgxpool.ParseConfig(parsed.String())
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 1, 0, 0
	installDatabaseDurabilityGuard(cfg.ConnConfig)
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool, parsed.String()
}

func TestRecoveryJournalSenderRestrictedPrincipalCannotReadOrModifyApplicationData(t *testing.T) {
	p, owner, _, fact := newRecoveryJournalIntentFixture(t, false)
	pool, _ := newRestrictedRecoverySenderFixture(t, p)
	sender := *owner
	sender.pool = pool
	sender.sender = true
	sender.keyID = ""
	sender.decryptionKeys = nil
	ctx := context.Background()
	if _, err := owner.stage(ctx, "22222222222222222222222222222222", "revoke_identity", fact); err != nil {
		t.Fatal(err)
	}
	if progress, err := sender.deliverOldest(ctx); err != nil || !progress {
		t.Fatal("restricted sender could not attach its verified receipt", err)
	}
	for _, sql := range []string{`SELECT * FROM public.users`, `SELECT * FROM public.devices`, `UPDATE public.devices SET status='revoked'`,
		`INSERT INTO public.recovery_journal_intents(instance,event_id,envelope) VALUES(repeat('1',32),repeat('2',32),'{}'::bytea)`,
		`ALTER TABLE public.recovery_journal_intents ADD COLUMN untrusted integer`} {
		_, err := pool.Exec(ctx, sql)
		var state interface{ SQLState() string }
		if !errors.As(err, &state) || state.SQLState() != "42501" {
			t.Fatal("sender boundary did not refuse the operation with insufficient privilege", sql, err)
		}
	}
	if _, err := sender.stage(ctx, "33333333333333333333333333333333", "revoke_identity", fact); err == nil {
		t.Fatal("sender staged an unauthorized new decision")
	}
	if _, err := p.admin.Exec(ctx, `GRANT SELECT ON public.users TO milvago_recovery_sender`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = p.admin.Exec(context.Background(), `REVOKE SELECT ON public.users FROM milvago_recovery_sender`)
	})
	if progress, err := sender.deliverOldest(ctx); err == nil || progress {
		t.Fatal("sender accepted an unrelated application data grant", err)
	}
	if err := initializeRecoveryJournalSenderPrivileges(ctx, p.admin); err == nil {
		t.Fatal("privilege initializer accepted an overprivileged existing sender")
	}
	if _, err := p.admin.Exec(ctx, `REVOKE SELECT ON public.users FROM milvago_recovery_sender`); err != nil {
		t.Fatal(err)
	}
}
