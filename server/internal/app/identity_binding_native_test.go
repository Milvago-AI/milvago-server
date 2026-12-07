package app

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestIdentityBindingNativeCatalogDamageRefusesBeforePublishing(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	address := os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL")
	parsed, err := url.Parse(address)
	if err != nil || parsed.User == nil || parsed.User.Username() != "fixture_admin" || parsed.Path != "/milvago_test" ||
		(parsed.Hostname() != "localhost" && parsed.Hostname() != "127.0.0.1" && parsed.Hostname() != "database") {
		t.Fatal("native damage checks require the disposable fixture administrator")
	}
	root, err := pgx.Connect(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close(ctx)
	for name, mutation := range map[string]string{
		"missing-extension":     `DROP EXTENSION milvago_lockcheck`,
		"missing-private-grant": `REVOKE ALL ON FUNCTION pg_catalog.milvago_advisory_lock_held(bigint,boolean) FROM milvago_migration`,
		"public-execution":      `GRANT EXECUTE ON FUNCTION pg_catalog.milvago_advisory_lock_held(bigint,boolean) TO PUBLIC`,
		"runtime-execution":     `GRANT EXECUTE ON FUNCTION pg_catalog.milvago_advisory_lock_held(bigint,boolean) TO milvago_runtime`,
		"unsafe-parallel":       `ALTER FUNCTION pg_catalog.milvago_advisory_lock_held(bigint,boolean) PARALLEL SAFE`,
		"extra-member":          `CREATE FUNCTION pg_catalog.synthetic_native_extra() RETURNS integer LANGUAGE sql AS $$SELECT 1$$;ALTER EXTENSION milvago_lockcheck ADD FUNCTION pg_catalog.synthetic_native_extra()`,
	} {
		t.Run(name, func(t *testing.T) {
			tx, err := root.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			if _, err = tx.Exec(ctx, mutation); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `SET LOCAL ROLE milvago_migration`); err != nil {
				t.Fatal(err)
			}
			var before, after string
			const snapshot = `SELECT jsonb_agg(jsonb_build_array(p.oid,p.prosrc,p.proacl,p.proconfig) ORDER BY p.oid)::text
 FROM pg_proc p WHERE p.pronamespace='public'::regnamespace AND p.proname IN('require_identity_binding_context','record_identity_binding','close_identity_binding','resolve_identity_binding')`
			if err = tx.QueryRow(ctx, snapshot).Scan(&before); err != nil {
				t.Fatal(err)
			}
			if err = initializeIdentityBindingProtocol(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
				t.Fatal("damaged native support authorized publication")
			}
			if err = tx.QueryRow(ctx, snapshot).Scan(&after); err != nil || before != after {
				t.Fatal("native refusal changed the published entries", err)
			}
		})
	}
}

func TestIdentityBindingNativeUpgradePreservesOIDAndPrivateEntries(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, identityBindingContextLegacyV1SQL); err != nil {
		t.Fatal(err)
	}
	var before uint32
	if err := p.admin.QueryRow(ctx, `SELECT 'public.require_identity_binding_context(uuid)'::regprocedure::oid`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 2; n++ {
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = initializeIdentityBindingProtocol(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var after uint32
	var body string
	if err := p.admin.QueryRow(ctx, `SELECT oid,prosrc FROM pg_proc WHERE oid='public.require_identity_binding_context(uuid)'::regprocedure`).Scan(&after, &body); err != nil {
		t.Fatal(err)
	}
	if before != after || strings.Contains(body, "pg_locks") || !strings.Contains(body, "pg_catalog.milvago_advisory_lock_held") {
		t.Fatal("upgrade replaced the guard identity or retained the old lock scan")
	}
}

func TestIdentityBindingNativeUnknownContractsRefuseWithoutRepair(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	unknown := strings.Replace(identityBindingContextLegacyV1SQL, "BEGIN\n", "BEGIN\n PERFORM 1;\n", 1)
	for name, mutation := range map[string]string{
		"unknown-body":       unknown,
		"unexpected-grant":   `GRANT EXECUTE ON FUNCTION public.require_identity_binding_context(uuid) TO milvago_runtime`,
		"unknown-overload":   `CREATE FUNCTION public.require_identity_binding_context(text) RETURNS void LANGUAGE plpgsql AS $$BEGIN RETURN; END$$`,
		"partial":            `DROP FUNCTION public.close_identity_binding(uuid,uuid)`,
		"unsafe-setting":     `ALTER FUNCTION public.require_identity_binding_context(uuid) SET jit=on`,
		"changed-volatility": `ALTER FUNCTION public.require_identity_binding_context(uuid) VOLATILE`,
	} {
		t.Run(name, func(t *testing.T) {
			tx, err := p.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			if _, err = tx.Exec(ctx, mutation); err != nil {
				t.Fatal(err)
			}
			const snapshot = `SELECT coalesce(jsonb_agg(jsonb_build_array(p.oid,p.prosrc,p.proacl,p.proconfig,p.provolatile) ORDER BY p.oid),'[]'::jsonb)::text
 FROM pg_proc p WHERE p.pronamespace='public'::regnamespace AND p.proname IN('require_identity_binding_context','record_identity_binding','close_identity_binding','resolve_identity_binding')`
			var before, after string
			if err = tx.QueryRow(ctx, snapshot).Scan(&before); err != nil {
				t.Fatal(err)
			}
			if err = initializeIdentityBindingProtocol(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
				t.Fatal("unknown predecessor was silently repaired")
			}
			if err = tx.QueryRow(ctx, snapshot).Scan(&after); err != nil || before != after {
				t.Fatal("refused initialization changed the installed contract", err)
			}
		})
	}
}

func TestIdentityBindingNativeGuardReadsActualBackendOwnership(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	for _, check := range []struct {
		name, pin string
		allowed   bool
	}{
		{"missing", `SELECT $1::text IS NOT NULL`, false},
		{"transaction-shared", `SELECT pg_advisory_xact_lock_shared(hashtextextended('milvago-barrier:'||$1::text,0))`, true},
		{"transaction-exclusive", `SELECT pg_advisory_xact_lock(hashtextextended('milvago-barrier:'||$1::text,0))`, true},
		{"two-integer-namespace", `SELECT pg_advisory_xact_lock_shared((hashtextextended('milvago-barrier:'||$1::text,0)>>32)::bit(32)::integer,hashtextextended('milvago-barrier:'||$1::text,0)::bit(32)::integer)`, false},
		{"rolled-back-savepoint", `SAVEPOINT pin;SELECT pg_advisory_xact_lock_shared(hashtextextended('milvago-barrier:'||$1::text,0));ROLLBACK TO SAVEPOINT pin`, false},
	} {
		t.Run(check.name, func(t *testing.T) {
			tx, err := tenantTx(ctx, p.admin, p.org)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			if _, err = tx.Exec(ctx, check.pin, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, `SELECT public.require_identity_binding_context($1)`, p.org)
			if check.allowed {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != "42501" {
				t.Fatal("unowned privacy pin was admitted", err)
			}
		})
	}
	connection, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(ctx)
	holder, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('milvago-barrier:'||$1::text,0))`, p.org); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	_, err = tx.Exec(ctx, `SELECT public.require_identity_binding_context($1)`, p.org)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "42501" {
		t.Fatal("another backend's lock authorized this backend", err)
	}
}

func TestIdentityBindingNativeGuardRequiresEveryPinInTwentyOneLevelChain(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	chain := []string{p.org}
	for n := 1; n <= 20; n++ {
		var child string
		if err := p.admin.QueryRow(ctx, `INSERT INTO public.organizations(name,parent_id) VALUES('Synthetic native privacy scope',$1) RETURNING id::text`, chain[n-1]).Scan(&child); err != nil {
			t.Fatal(err)
		}
		chain = append(chain, child)
	}
	for missing := -1; missing < len(chain); missing++ {
		tx, err := tenantTx(ctx, p.admin, chain[len(chain)-1])
		if err != nil {
			t.Fatal(err)
		}
		for n, org := range chain {
			if n == missing {
				continue
			}
			if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('milvago-barrier:'||$1::text,0))`, org); err != nil {
				rollbackReadmodelWork(tx)
				t.Fatal(err)
			}
		}
		_, err = tx.Exec(ctx, `SELECT public.require_identity_binding_context($1)`, chain[len(chain)-1])
		rollbackReadmodelWork(tx)
		if missing == -1 {
			if err != nil {
				t.Fatal("complete chain refused", err)
			}
			continue
		}
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "42501" {
			t.Fatal("missing ancestor pin admitted", missing, err)
		}
	}
	for _, damaged := range []string{"over-depth", "cycle"} {
		t.Run(damaged, func(t *testing.T) {
			tx, err := tenantTx(ctx, p.admin, chain[len(chain)-1])
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			tenant := chain[len(chain)-1]
			pins := append([]string(nil), chain...)
			if damaged == "over-depth" {
				if err = tx.QueryRow(ctx, `INSERT INTO public.organizations(name,parent_id) VALUES('Synthetic over-depth scope',$1) RETURNING id::text`, tenant).Scan(&tenant); err != nil {
					t.Fatal(err)
				}
				pins = append(pins, tenant)
			} else {
				// Inject a corrupt fixture graph in a transaction that always rolls
				// back. The guard must reject it independently of mutation triggers.
				if _, err = tx.Exec(ctx, `ALTER TABLE public.organizations DISABLE TRIGGER USER;UPDATE public.organizations SET parent_id=$1 WHERE id=$2`, pgx.QueryExecModeSimpleProtocol, tenant, chain[1]); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, tenant); err != nil {
				t.Fatal(err)
			}
			for _, org := range pins {
				if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('milvago-barrier:'||$1::text,0))`, org); err != nil {
					t.Fatal(err)
				}
			}
			_, err = tx.Exec(ctx, `SELECT public.require_identity_binding_context($1)`, tenant)
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != "42501" {
				t.Fatal("corrupt or truncated chain was admitted", err)
			}
		})
	}
}

func TestIdentityBindingNativeSessionPinsEndWhenActuallyUnlocked(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	for _, mode := range []struct{ lock, unlock string }{
		{"pg_advisory_lock_shared", "pg_advisory_unlock_shared"}, {"pg_advisory_lock", "pg_advisory_unlock"},
	} {
		connection, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer connection.Close(ctx)
			if _, err = connection.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, p.org); err != nil {
				t.Fatal(err)
			}
			if _, err = connection.Exec(ctx, `SELECT pg_catalog.`+mode.lock+`(hashtextextended('milvago-barrier:'||$1::text,0))`, p.org); err != nil {
				t.Fatal(err)
			}
			if _, err = connection.Exec(ctx, `SELECT public.require_identity_binding_context($1)`, p.org); err != nil {
				t.Fatal(err)
			}
			var released bool
			if err = connection.QueryRow(ctx, `SELECT pg_catalog.`+mode.unlock+`(hashtextextended('milvago-barrier:'||$1::text,0))`, p.org).Scan(&released); err != nil || !released {
				t.Fatal("session pin did not release", err)
			}
			_, err = connection.Exec(ctx, `SELECT public.require_identity_binding_context($1)`, p.org)
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != "42501" {
				t.Fatal("released pin remained an authorization proof", err)
			}
		}()
	}
}

func TestIdentityBindingNativeGuardRequiresFreshStatementIsolation(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	for _, isolation := range []pgx.TxIsoLevel{pgx.RepeatableRead, pgx.Serializable} {
		t.Run(string(isolation), func(t *testing.T) {
			tx, err := p.admin.BeginTx(ctx, pgx.TxOptions{IsoLevel: isolation})
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true),pg_advisory_xact_lock_shared(hashtextextended('milvago-barrier:'||$1::text,0))`, p.org); err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, `SELECT public.require_identity_binding_context($1)`, p.org)
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != "55000" || failure.ConstraintName != "milvago_identity_binding_not_ready" {
				t.Fatal("stale transaction isolation was admitted", err)
			}
		})
	}
}

func TestIdentityBindingNativeMigrationSharesExistingSchemaFence(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	connection, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(ctx)
	holder, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock(726403212)`); err != nil {
		t.Fatal(err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeIdentityBindingProtocol(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("initializer crossed another migration's schema fence")
	}
}

func TestIdentityBindingNativeSupportStaysPrivateToMigration(t *testing.T) {
	p, projector := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	for _, pool := range []*pgxpool.Pool{p.admin, p.a.db, projector} {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		err = validatePostgresNativeSupport(ctx, tx, p.a.config.RuntimeRole, "milvago_projector")
		rollbackReadmodelWork(tx)
		if (pool == p.admin) != (err == nil) {
			t.Fatal("native execution crossed a role boundary", err)
		}
	}
}
