package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newProductionEnduranceFleetFixture(t *testing.T) (*observabilityFixture, []string, []string) {
	t.Helper()
	f, credentials, devices := newProductionFleetFixture(t)
	previous := f.admin
	config := previous.Config().Copy()
	connect := config.AfterConnect
	tenant := f.org
	// This synthetic administrator serves one tenant. A cancellation or pool
	// lifetime can replace its first session; keep RLS active on every replacement.
	// Product pools continue to bind each request in their own transaction.
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if connect != nil {
			if err := connect(ctx, conn); err != nil {
				return err
			}
		}
		_, err := conn.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, tenant)
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	bound, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	if err = bound.Ping(ctx); err != nil {
		bound.Close()
		t.Fatal(err)
	}
	t.Cleanup(bound.Close)
	previous.Close()
	f.admin = bound
	return f, credentials, devices
}

// Preserve bounded, non-identifying evidence before the owned database is removed.
// The load is already cancelled; diagnostic failure never changes its result.
func logProductionEndurancePresenceState(t *testing.T, f *observabilityFixture) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tx, err := f.admin.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Logf("endurance_presence_failure diagnostic_error=%T", err)
		return
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, f.org); err != nil {
		t.Logf("endurance_presence_failure diagnostic_error=%T", err)
		return
	}
	var ageMS, validMS int64
	var published, source, policy bool
	err = tx.QueryRow(ctx, `SELECT
 CASE WHEN isfinite(h.as_of) THEN least(3600000,greatest(-3600000,extract(epoch FROM (clock_timestamp()-h.as_of))*1000))::bigint ELSE -1 END,
 CASE WHEN isfinite(h.valid_until) THEN least(60000,greatest(-60000,extract(epoch FROM (h.valid_until-clock_timestamp()))*1000))::bigint ELSE -60001 END,
 h.published_once,h.source_snapshot IS NOT NULL,h.retention_days=s.retention_days
 FROM public.readmodel_presence_snapshots h JOIN public.settings s USING(organization_id)
 WHERE h.organization_id=$1`, f.org).Scan(&ageMS, &validMS, &published, &source, &policy)
	if err != nil {
		t.Logf("endurance_presence_failure diagnostic_error=%T", err)
		return
	}
	t.Logf("endurance_presence_failure snapshot_age_ms=%d valid_for_ms=%d published_once=%t source_snapshot=%t retention_matches=%t", ageMS, validMS, published, source, policy)
}

func TestProductionEndurancePreloadRebindsTenantAfterReconnect(t *testing.T) {
	f, _, devices := newProductionEnduranceFleetFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	base := time.Now().UTC().Truncate(24 * time.Hour).Add(-24 * time.Hour)
	prepareFixtureFactDay(t, f.admin, base)
	replace := func() {
		t.Helper()
		held, err := f.admin.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		raw := held.Hijack()
		before := raw.PgConn().PID()
		if err = raw.Close(ctx); err != nil {
			t.Fatal(err)
		}
		var after uint32
		if err = f.admin.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&after); err != nil || before == after {
			t.Fatal("fixture connection was not replaced", err)
		}
	}
	replace()
	productionEndurancePreload(t, ctx, f, devices, "synthetic-reconnect.example.invalid", base, 8001)
	replace()
	var safe bool
	var facts, receipts, contents int
	if err := f.admin.QueryRow(ctx, `SELECT NOT rolsuper AND NOT rolbypassrls FROM pg_roles WHERE rolname=current_user`).Scan(&safe); err != nil || !safe {
		t.Fatal("fixture bypassed role security", safe, err)
	}
	if err := f.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.shadow_events WHERE organization_id=$1),
 (SELECT count(*) FROM public.event_registry WHERE organization_id=$1),
 (SELECT count(*) FROM public.shadow_content WHERE organization_id=$1)`, f.org).Scan(&facts, &receipts, &contents); err != nil || facts != 8001 || receipts != 8001 || contents != 1 {
		t.Fatal("reconnected preload lost tenant custody", facts, receipts, contents, err)
	}
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id','',true)`); err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity)
 VALUES($1,$2,'e4750000-0000-4000-8000-000000000001',$3,'prompt','chatgpt.com','chrome','browser','observed',1,1,'unknown')`, f.org, devices[0], base)
	var denied *pgconn.PgError
	if !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatal("missing tenant was not denied after reconnect", err)
	}
}
