package app

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type tenantSetupQueries struct{ begins, setups atomic.Int32 }

func (c *tenantSetupQueries) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "begin") {
		c.begins.Add(1)
	}
	if strings.HasPrefix(data.SQL, "SELECT set_config('milvago.organization_id'") {
		c.setups.Add(1)
	}
	return ctx
}
func (*tenantSetupQueries) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestDeviceTenantBeginRefusesNonUUIDCommandText(t *testing.T) {
	for _, value := range []string{"", "org", "'", "00000000-0000-0000-0000-000000000000';COMMIT;--",
		"00000000-0000-0000-0000-000000000000\n", "00000000-0000-0000-0000-000000000000\x00",
		"{\"image\":\"synthetic.png\"}", strings.Repeat("0", 10000)} {
		if options, ok := deviceTenantBeginOptions(value); ok || options.BeginQuery != "" {
			t.Fatal("untrusted command text entered the device transaction prelude")
		}
	}
	for _, value := range []string{"00000000-0000-0000-0000-000000000000", "DE000000-0000-4000-8000-000000000099"} {
		if _, ok := deviceTenantBeginOptions(value); !ok {
			t.Fatal("stored UUID could not use the bounded transaction prelude")
		}
	}
}

func TestDeviceTenantTransactionUsesOneTripAndRestoresPooledScope(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	counts := &tenantSetupQueries{}
	config := p.a.db.Config().Copy()
	config.MaxConns, config.MinConns = 1, 0
	config.ConnConfig.Tracer = counts
	config.ConnConfig.RuntimeParams["plan_cache_mode"] = "force_generic_plan"
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var originalScope, originalApplication string
	if err = pool.QueryRow(ctx, `SELECT coalesce(current_setting('milvago.organization_id',true),''),current_setting('application_name')`).Scan(&originalScope, &originalApplication); err != nil {
		t.Fatal(err)
	}
	for _, call := range []struct {
		name, org, mode string
		plain, own      bool
		setups          int32
	}{
		{"device", p.org, "force_generic_plan", true, true, 0},
		{"foreign", "de000000-0000-4000-8000-000000000099", "force_generic_plan", true, false, 0},
		{"other_workload", p.org, "force_custom_plan", false, true, 1},
	} {
		t.Run(call.name, func(t *testing.T) {
			counts.begins.Store(0)
			counts.setups.Store(0)
			work := context.WithValue(ctx, partitionFreeDeviceSetupKey{}, call.plain)
			tx, err := tenantTx(work, pool, call.org)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			if _, ok := tx.(*databaseDurableTx); !ok {
				t.Fatal("device transaction bypassed commit confirmation")
			}
			if counts.begins.Load() != 1 || counts.setups.Load() != call.setups {
				t.Fatal("transaction setup changed its round-trip budget", counts.begins.Load(), counts.setups.Load())
			}
			var scope, mode string
			var own bool
			var foreign int
			if err = tx.QueryRow(ctx, `SELECT current_setting('milvago.organization_id'),current_setting('plan_cache_mode'),
 EXISTS(SELECT 1 FROM devices WHERE id=$1),(SELECT count(*)::integer FROM devices WHERE organization_id<>$2::uuid)`, p.device, call.org).Scan(&scope, &mode, &own, &foreign); err != nil || scope != call.org || mode != call.mode || own != call.own || foreign != 0 {
				t.Fatal("device prelude changed scoped visibility or planning", scope, mode, own, foreign, err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err = pool.QueryRow(ctx, `SELECT coalesce(current_setting('milvago.organization_id',true),''),current_setting('plan_cache_mode')`).Scan(&scope, &mode); err != nil || scope != originalScope || mode != "force_generic_plan" {
				t.Fatal("pooled connection retained a completed transaction's context", scope, mode, err)
			}
		})
	}
	// Non-UUID callers retain parameter binding, even when they contain SQL.
	poison := "'; SET application_name='synthetic-injected'; --"
	work := context.WithValue(ctx, partitionFreeDeviceSetupKey{}, true)
	tx, err := tenantTx(work, pool, poison)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var scope, application string
	if err = tx.QueryRow(ctx, `SELECT current_setting('milvago.organization_id'),current_setting('application_name')`).Scan(&scope, &application); err != nil || scope != poison || application != originalApplication {
		t.Fatal("non-UUID tenant input escaped parameter binding", application, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	canceled, stop := context.WithCancel(work)
	stop()
	if tx, err = tenantTx(canceled, pool, p.org); err == nil || tx != nil {
		t.Fatal("canceled device setup retained a transaction", err)
	}
	if err = pool.Ping(ctx); err != nil {
		t.Fatal("device setup failed to return its sole pool connection", err)
	}
}

func TestDeviceTenantPreludeFailureReturnsTheSoleConnection(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	config := p.a.db.Config().Copy()
	config.MaxConns, config.MinConns = 1, 0
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var original string
	if err = pool.QueryRow(ctx, `SELECT coalesce(current_setting('milvago.organization_id',true),'')`).Scan(&original); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"statement_error", "cancellation"} {
		t.Run(name, func(t *testing.T) {
			query := "begin; SELECT set_config('milvago.organization_id','synthetic-uncommitted',true); SELECT 1/0"
			work := ctx
			if name == "cancellation" {
				query = "begin; SELECT set_config('milvago.organization_id','synthetic-uncommitted',true); SELECT pg_sleep(2)"
				var stop context.CancelFunc
				work, stop = context.WithTimeout(ctx, 100*time.Millisecond)
				defer stop()
			}
			tx, err := beginDatabaseTxOptions(work, pool, pgx.TxOptions{BeginQuery: query})
			if err == nil || tx != nil {
				t.Fatal("failed transaction prelude retained an owned transaction", err)
			}
			var scope string
			if err = pool.QueryRow(ctx, `SELECT coalesce(current_setting('milvago.organization_id',true),'')`).Scan(&scope); err != nil || scope != original {
				t.Fatal("failed transaction prelude contaminated its replacement connection", scope, err)
			}
			// The replacement query already proves the sole slot is reusable.
			// Its AfterRelease hook may still be completing asynchronously.
			requireFixturePoolAcquiredConns(t, pool, 0)
		})
	}
}
