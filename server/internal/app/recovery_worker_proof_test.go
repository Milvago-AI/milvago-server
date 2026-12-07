package app

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func newRecoveryWorkerProofFixture(t *testing.T) *bootAnchorFixture {
	t.Helper()
	f := newBootAnchorFixture(t, false)
	// Use the real projector migration, including schema USAGE, before testing
	// its new proof reader. The generic projection fixture has only API grants.
	if err := initializeRuntimeReadmodels(context.Background(), f.p.admin, f.p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}

	tx, err := f.p.admin.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeRecoveryWorkerProof(context.Background(), tx, f.target.instance, f.p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := f.p.admin.Exec(context.Background(), `DROP FUNCTION public.recovery_worker_boot_proof(text,text)`); err != nil {
			t.Error(err)
		}
	})
	f.release(t)
	return f
}

func recoveryWorkerPoolConfig(t *testing.T, f *bootAnchorFixture, projector bool) (Config, *pgxpool.Config) {
	t.Helper()
	config := Config{Role: RoleHealthMaintenance, MigrationURL: f.p.a.config.MigrationURL, RuntimeRole: f.p.a.config.RuntimeRole, recoveryBoot: pointerServingFenceProof(f.proof())}
	dsn := config.MigrationURL
	if projector {
		config.Role = RoleProjector
		config.ProjectorRole = "milvago_projector"
		parsed, err := url.Parse(f.p.a.config.DatabaseURL)
		if err != nil {
			t.Fatal(err)
		}
		parsed.User = url.UserPassword(config.ProjectorRole, "fixture-projector")
		dsn = parsed.String()
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns, cfg.MinConns = 1, 0
	installDatabaseDurabilityGuard(cfg.ConnConfig)
	return config, cfg
}

func TestRecoveryWorkerProofAllowsOwnerAndProjectorWithoutPrivateTableGrants(t *testing.T) {
	f := newRecoveryWorkerProofFixture(t)
	for _, projector := range []bool{false, true} {
		c, cfg := recoveryWorkerPoolConfig(t, f, projector)
		pool, err := openRecoveryOperationalPool(context.Background(), c, cfg)
		if err != nil {
			t.Fatal("current operational proof was refused", projector, err)
		}
		t.Cleanup(pool.Close)
		var value int
		if err = pool.QueryRow(context.Background(), `SELECT 1`).Scan(&value); err != nil || value != 1 {
			t.Fatal(err)
		}
		if projector {
			var narrow bool
			err = pool.QueryRow(context.Background(), `SELECT NOT has_table_privilege(current_user,'public.recovery_journal_checkpoint','SELECT,INSERT,UPDATE,DELETE')
    AND NOT has_table_privilege(current_user,'public.recovery_journal_boot_anchors','SELECT,INSERT,UPDATE,DELETE')
    AND NOT has_function_privilege(current_user,'public.recovery_journal_boot_proof(text,text)','EXECUTE')
    AND has_function_privilege(current_user,'public.recovery_worker_boot_proof(text,text)','EXECUTE')`).Scan(&narrow)
			if err != nil || !narrow {
				t.Fatal("worker gained private storage or the runtime proof reader", err)
			}
		}
	}
}

func TestRecoveryWorkerBorrowBlocksBootAndRejectsRevokedPool(t *testing.T) {
	f := newRecoveryWorkerProofFixture(t)
	c, cfg := recoveryWorkerPoolConfig(t, f, true)
	pool, err := openRecoveryOperationalPool(context.Background(), c, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	conn, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	target, name := servingFenceController(t, f)
	done := make(chan error, 1)
	go func() { _, err := target.beginRecovery(context.Background()); done <- err }()
	waitServingFenceController(t, f, name, done)
	conn.Release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("worker borrow retained its boot lock")
	}
	var value int
	if err = pool.QueryRow(context.Background(), `SELECT 1`).Scan(&value); !errors.Is(err, errRecoveryBootProof) {
		t.Fatal("old worker pool survived a boot change", err)
	}
}

func TestRecoveryWorkerProofRejectsPrivilegeAndFunctionDrift(t *testing.T) {
	f := newRecoveryWorkerProofFixture(t)
	for _, change := range []struct{ name, damage, restore string }{
		{"public grant", `GRANT EXECUTE ON FUNCTION public.recovery_worker_boot_proof(text,text) TO PUBLIC`, `REVOKE ALL ON FUNCTION public.recovery_worker_boot_proof(text,text) FROM PUBLIC`},
		{"invoker", `ALTER FUNCTION public.recovery_worker_boot_proof(text,text) SECURITY INVOKER`, `ALTER FUNCTION public.recovery_worker_boot_proof(text,text) SECURITY DEFINER`},
		{"volatility", `ALTER FUNCTION public.recovery_worker_boot_proof(text,text) VOLATILE`, `ALTER FUNCTION public.recovery_worker_boot_proof(text,text) STABLE`},
		{"body", `CREATE OR REPLACE FUNCTION public.recovery_worker_boot_proof(expected_instance text,expected_boot text) RETURNS TABLE(sequence bigint,record_hash bytea,head bytea,released_at timestamptz) LANGUAGE sql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,pg_temp AS $workerproof$SELECT * FROM public.recovery_journal_boot_proof(expected_instance,expected_boot) WHERE false$workerproof$`, `CREATE OR REPLACE FUNCTION public.recovery_worker_boot_proof(expected_instance text,expected_boot text) RETURNS TABLE(sequence bigint,record_hash bytea,head bytea,released_at timestamptz) LANGUAGE sql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,pg_temp AS $workerproof$` + recoveryWorkerProofBody + `$workerproof$`},
		{"overload", `CREATE FUNCTION public.recovery_worker_boot_proof(integer) RETURNS boolean LANGUAGE sql AS 'SELECT true'`, `DROP FUNCTION public.recovery_worker_boot_proof(integer)`},
		{"runtime grant", `GRANT EXECUTE ON FUNCTION public.recovery_journal_boot_proof(text,text) TO milvago_projector`, `REVOKE ALL ON FUNCTION public.recovery_journal_boot_proof(text,text) FROM milvago_projector`},
	} {
		t.Run(change.name, func(t *testing.T) {
			if _, err := f.p.admin.Exec(context.Background(), change.damage); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := f.p.admin.Exec(context.Background(), change.restore); err != nil {
					t.Fatal(err)
				}
			}()
			var before string
			query := `SELECT jsonb_agg(jsonb_build_array(p.oid,p.prosrc,p.prosecdef,p.provolatile,p.proacl,p.proconfig) ORDER BY p.oid)::text
            FROM pg_catalog.pg_proc p WHERE p.pronamespace='public'::regnamespace AND p.proname IN('recovery_journal_boot_proof','recovery_worker_boot_proof')`
			if err := f.p.admin.QueryRow(context.Background(), query).Scan(&before); err != nil {
				t.Fatal(err)
			}
			c, cfg := recoveryWorkerPoolConfig(t, f, true)
			pool, err := openRecoveryOperationalPool(context.Background(), c, cfg)
			if pool != nil {
				pool.Close()
			}
			if pool != nil || !errors.Is(err, errRecoveryBootProof) {
				t.Fatal("worker ignored altered authority", err)
			}
			if err := initializeRuntimeReadmodels(context.Background(), f.p.admin, f.p.a.config.RuntimeRole, "milvago_projector"); err == nil {
				t.Fatal("migration accepted an altered proof reader")
			}
			var after string
			if err := f.p.admin.QueryRow(context.Background(), query).Scan(&after); err != nil {
				t.Fatal(err)
			}
			if before != after {
				t.Fatal("migration repaired an unrecognized proof contract")
			}

		})
	}
	c, cfg := recoveryWorkerPoolConfig(t, f, true)
	pool, err := openRecoveryOperationalPool(context.Background(), c, cfg)
	if err != nil {
		t.Fatal("restored exact contract stayed unavailable", err)
	}
	pool.Close()
}

func TestRecoveryWorkerProofCannotBeCreatedUnderReadyBoot(t *testing.T) {
	f := newBootAnchorFixture(t, true)
	tx, err := f.p.admin.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeRecoveryWorkerProof(context.Background(), tx, f.target.instance, f.p.a.config.RuntimeRole, "milvago_projector"); !errors.Is(err, errRecoveryBootProof) {
		t.Fatal("new worker grants appeared under a ready boot", err)
	}
	if err = tx.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	var absent bool
	if err = f.p.admin.QueryRow(context.Background(), `SELECT to_regprocedure('public.recovery_worker_boot_proof(text,text)') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("failed worker migration retained an object", err)
	}
}

func TestRecoveryStateMigrationInstallsWorkerProofAndKeepsRuntimeGrantStrict(t *testing.T) {
	p := newProjectionFixture(t)
	newRestrictedRecoverySenderPrincipal(t, p, false)
	instance := strings.Repeat("a", 32)
	t.Setenv("RECOVERY_JOURNAL_INSTANCE", instance)
	c := Config{Role: RoleRecoveryStateMigrate, MigrationURL: p.a.config.MigrationURL, RuntimeRole: p.a.config.RuntimeRole, ProjectorRole: "milvago_projector"}
	for range 2 {
		if err := RunRecoveryStateMigration(context.Background(), c); err != nil {
			t.Fatal("state migration did not install or resume worker proof", err)
		}
	}
	var safe bool
	err := p.admin.QueryRow(context.Background(), `SELECT has_function_privilege('milvago_projector','public.recovery_worker_boot_proof(text,text)','EXECUTE')
  AND NOT has_function_privilege('milvago_projector','public.recovery_journal_boot_proof(text,text)','EXECUTE')
  AND NOT has_table_privilege('milvago_projector','public.recovery_journal_checkpoint','SELECT,INSERT,UPDATE,DELETE')`).Scan(&safe)
	if err != nil || !safe {
		t.Fatal("state migration widened operational privileges", err)
	}
}

func TestRecoveryWorkerProofSurvivesExactReadmodelMigration(t *testing.T) {
	f := newRecoveryWorkerProofFixture(t)
	if err := initializeRuntimeReadmodels(context.Background(), f.p.admin, f.p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("exact projector proof was refused by a repeated readmodel migration", err)
	}
	c, cfg := recoveryWorkerPoolConfig(t, f, true)
	pool, err := openRecoveryOperationalPool(context.Background(), c, cfg)
	if err != nil {
		t.Fatal("readmodel migration removed worker admission", err)
	}
	pool.Close()
}
