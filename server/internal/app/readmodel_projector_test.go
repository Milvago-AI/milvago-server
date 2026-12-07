package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func newRestrictedProjectorFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, _ := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = initializePresenceSnapshots(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationDirectory(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = initializeReadmodelProjector(ctx, tx, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	cfg := p.admin.Config().Copy()
	cfg.ConnConfig.User, cfg.ConnConfig.Password = "milvago_projector", "fixture-projector"
	cfg.MaxConns, cfg.MinConns = 2, 0
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return p, pool
}

func TestReadmodelWorkerRestrictedProjectorPublishesAndBackfills(t *testing.T) {
	p, pool := newRestrictedProjectorFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedPresenceReadmodel(t, p, at, 1, "synthetic-presence.example.invalid", "observed", "presence")
	seedPresenceReadmodel(t, p, at.Add(time.Minute), 2, "synthetic-presence.example.invalid", "blocked", "presence")
	if result, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || result.Published != 1 {
		t.Fatal("restricted projector could not publish its exact derived state", result, err)
	}
	var visits, blocked int
	if err := p.admin.QueryRow(ctx, `SELECT visits,blocked FROM readmodel_presence_hours WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3`, p.org, p.device, at).Scan(&visits, &blocked); err != nil || visits != 2 || blocked != 1 {
		t.Fatal("restricted projection differs from retained source", visits, blocked, err)
	}
	if result, err := presenceBackfillBatch(ctx, pool, p.org, at.Truncate(24*time.Hour), 500); err != nil || !result.Completed || result.Roots != 1 {
		t.Fatal("restricted projector could not resume source coverage", result, err)
	}
	if _, err := enqueuePresenceRefreshBatch(ctx, pool, p.org, 500); err != nil {
		t.Fatal("restricted projector could not refresh current policy", err)
	}
	if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || !result.Published {
		t.Fatal("restricted single-bucket publisher could not acknowledge backfill", result, err)
	}
}

func TestReadmodelWorkerRestrictedProjectorRejectsExcessPrivileges(t *testing.T) {
	p, _ := newRestrictedProjectorFixture(t)
	ctx := context.Background()
	for _, grant := range []string{
		`GRANT UPDATE(id) ON public.devices TO milvago_projector`,
		`GRANT SELECT ON public.users TO milvago_projector`,
		`GRANT SELECT(user_key) ON public.readmodel_presence_account_hours TO milvago_projector`,
		`GRANT SELECT ON public.readmodel_presence_account_days TO milvago_projector`,
		`GRANT EXECUTE ON FUNCTION public.read_presence_platform_state(uuid,timestamptz,timestamptz,integer,integer,text[]) TO milvago_projector`,
		`GRANT EXECUTE ON FUNCTION public.presence_snapshot_expiry(uuid,timestamptz,timestamptz,pg_snapshot) TO milvago_projector`,
		`GRANT EXECUTE ON FUNCTION public.presence_snapshot_first(uuid,text,timestamptz,timestamptz,pg_snapshot) TO milvago_projector`,
		`GRANT EXECUTE ON FUNCTION public.read_current_presence_platform_rows(uuid,integer,integer,text[],boolean) TO milvago_projector`,
		`GRANT EXECUTE ON FUNCTION public.current_presence_ready(uuid,integer,boolean) TO milvago_projector`,
		`GRANT SELECT(payload) ON public.readmodel_presence_snapshots TO milvago_projector`,
		`GRANT SELECT(accounts) ON public.readmodel_presence_snapshot_rows TO milvago_projector`,
		`GRANT EXECUTE ON FUNCTION public.purge_presence_snapshot(uuid) TO milvago_projector`,
		`GRANT EXECUTE ON FUNCTION public.read_conversation_chronology(uuid,uuid,text,text,text,text[]) TO milvago_projector`,
		`GRANT EXECUTE ON FUNCTION public.read_conversation_chronology_members(uuid,uuid,text,text,text,text[]) TO milvago_projector`,
		`GRANT EXECUTE ON FUNCTION public.read_conversation_correlation_bulk(uuid,uuid[],text[],text[],text[],text[]) TO milvago_projector`,
		`GRANT EXECUTE ON FUNCTION public.read_conversation_chronology_bulk(uuid,uuid[],text[],text[],text[],jsonb) TO milvago_projector`,
		`GRANT EXECUTE ON FUNCTION public.read_conversation_chronology_bulk_members(uuid,uuid[],text[],text[],text[],jsonb) TO milvago_projector`,
		`GRANT EXECUTE ON FUNCTION public.read_conversation_chronology_bulk_projection(uuid,uuid[],text[],text[],text[],jsonb) TO milvago_projector`,
		`GRANT EXECUTE ON FUNCTION public.conversation_chronology_map(uuid,uuid,text,text,text,text[],boolean) TO milvago_projector`,
		`GRANT EXECUTE ON FUNCTION public.conversation_projection_scopes(uuid,uuid[],text[],text[],text[]) TO milvago_projector`,
		`GRANT EXECUTE ON FUNCTION public.conversation_chronology_bulk_map(uuid,uuid[],text[],text[],text[],jsonb,boolean) TO milvago_projector`,
		`GRANT EXECUTE ON FUNCTION public.conversation_chronology_bulk_map_mode(uuid,uuid[],text[],text[],text[],jsonb,integer) TO milvago_projector`,
		`GRANT EXECUTE ON FUNCTION public.conversation_chronology_ready(uuid,uuid,text,text,text) TO milvago_projector`,
		`GRANT SELECT(first_at) ON public.readmodel_conversation_starts TO milvago_projector`,
		`GRANT SELECT ON public.readmodel_chronology_coverage TO milvago_projector`,
	} {
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, grant); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err = initializeReadmodelProjector(ctx, tx, "milvago_projector"); err == nil {
			_ = tx.Rollback(ctx)
			t.Fatal("projector validation accepted excessive existing privileges", grant)
		}
		_ = tx.Rollback(ctx)
	}
}

func TestReadmodelWorkerRestrictedProjectorCannotReadSecretsOrWriteSources(t *testing.T) {
	p, pool := newRestrictedProjectorFixture(t)
	ctx := context.Background()
	queries := []string{
		`SELECT * FROM public.devices`,
		`SELECT * FROM public.settings`,
		`SELECT * FROM public.users`,
		`SELECT * FROM public.shadow_content`,
		`SELECT * FROM public.shadow_event_metadata`,
		`SELECT * FROM public.shadow_events`,
		`SELECT * FROM public.event_registry`,
		`SELECT * FROM milvago_storage.readmodel_presence_hours_h00`,
		`DELETE FROM public.shadow_events WHERE false`,
		`UPDATE public.devices SET id=id WHERE false`,
		`UPDATE public.settings SET retention_days=retention_days WHERE false`,
		`DELETE FROM public.audit WHERE false`,
		`CREATE TABLE public.synthetic_projector_escape(id integer)`,
		`SET ROLE milvago_migration`,
	}
	for _, query := range queries {
		if _, err := pool.Exec(ctx, query); err == nil {
			t.Fatal("projector escaped its derived-only authority", query)
		}
	}
	tx, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT * FROM public.readmodel_lock_devices($1,ARRAY[$2::uuid],true)`, "d9530000-0000-4000-8000-000000000001", p.device); err == nil {
		t.Fatal("projector lock helper accepted another organization scope")
	}
	_ = tx.Rollback(ctx)
	tx, err = tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT * FROM public.readmodel_lock_devices($1,array_fill($2::uuid,ARRAY[501]),true)`, p.org, p.device); err == nil {
		t.Fatal("projector helper accepted an unbounded device lock array")
	}
}
