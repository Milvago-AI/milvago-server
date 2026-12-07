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

type productionSourceCalendarTrace struct {
	tables map[string]*atomic.Int64
}

func (trace *productionSourceCalendarTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "SELECT (c.relowner=current_user::regrole") && len(data.Args) > 0 {
		if name, ok := data.Args[0].(string); ok && trace.tables[name] != nil {
			trace.tables[name].Add(1)
		}
	}
	return ctx
}

func (*productionSourceCalendarTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func productionSourceCalendarPool(t *testing.T, p *projectionFixture, tables ...string) (*pgxpool.Pool, *productionSourceCalendarTrace) {
	t.Helper()
	trace := &productionSourceCalendarTrace{tables: make(map[string]*atomic.Int64)}
	for _, name := range tables {
		trace.tables["public."+name] = &atomic.Int64{}
	}
	config := p.admin.Config().Copy()
	config.MaxConns = 1
	config.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool, trace
}

func prepareProductionSourceCalendar(t *testing.T, p *projectionFixture, table, index string) int {
	t.Helper()
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24 * time.Hour)
	for offset := 8; offset < 44; offset++ {
		if err := prepareFactStorageDay(ctx, p.admin, table, day.AddDate(0, 0, offset)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, "DROP INDEX IF EXISTS "+pgx.Identifier{"public", index}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	var leaves int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_inherits WHERE inhparent=to_regclass($1)`, "public."+table).Scan(&leaves); err != nil {
		t.Fatal(err)
	}
	if leaves <= productionSourceIndexLeafBatch || leaves > 2*productionSourceIndexLeafBatch {
		t.Fatal("fixture must span more than one bounded production pass", table, leaves)
	}
	return leaves
}

func requireProductionSourceCalendar(t *testing.T, p *projectionFixture, trace *productionSourceCalendarTrace, table, index string, leaves int) {
	t.Helper()
	checks := trace.tables["public."+table].Load()
	maximum := int64((leaves+productionSourceIndexLeafBatch-1)/productionSourceIndexLeafBatch + 1)
	if checks < 1 || checks > maximum {
		t.Fatal("production caller repeated the full calendar for individual leaves", table, checks, maximum)
	}
	var attached int
	var valid bool
	if err := p.admin.QueryRow(context.Background(), `SELECT count(*),coalesce(bool_and(i.indisvalid AND i.indisready AND i.indislive),false)
 FROM pg_inherits h JOIN pg_index i ON i.indexrelid=h.inhrelid WHERE h.inhparent=to_regclass($1)`, "public."+index).Scan(&attached, &valid); err != nil || attached != leaves || !valid {
		t.Fatal("bounded caller omitted or published an invalid daily index", table, attached, leaves, valid, err)
	}
}

func TestProductionErasureCallerBatchesAndRevalidatesItsWholeCalendar(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := initializeRuntimeReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	leaves := prepareProductionSourceCalendar(t, p, "shadow_events", conversationErasureSourceIndex)
	pool, trace := productionSourceCalendarPool(t, p, "shadow_events")
	if err := prepareProductionReadmodelIndexes(ctx, pool); err != nil {
		t.Fatal(err)
	}
	requireProductionSourceCalendar(t, p, trace, "shadow_events", conversationErasureSourceIndex, leaves)
	before := trace.tables["public.shadow_events"].Load()
	if err := prepareProductionReadmodelIndexes(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if trace.tables["public.shadow_events"].Load()-before != 1 {
		t.Fatal("a resumed production caller failed to revalidate its complete attached calendar")
	}
}

func TestHistoricalBootstrapBatchesIndexesBeforeRefusingUnpreparedSources(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	prepareHistoricalBootstrapSources(t, p)
	health := prepareProductionSourceCalendar(t, p, "detector_health", "detector_health_history_order")
	dlp := prepareProductionSourceCalendar(t, p, "dlp_decisions", "dlp_decisions_history_order")
	if tag, err := p.admin.Exec(ctx, `UPDATE milvago_storage.temporal_backfills SET complete=false WHERE relation='audit' AND complete`); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("fixture did not withhold a required historical source", err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `UPDATE milvago_storage.temporal_backfills SET complete=true WHERE relation='audit'`); err != nil {
			t.Error(err)
		}
	})
	config := historicalBootstrapFixtureConfig(p)
	config.HistoricalHealth, config.HistoricalDLP = true, true
	pool, trace := productionSourceCalendarPool(t, p, "detector_health", "dlp_decisions")
	if err := initializeHistoricalBootstrap(ctx, pool, config); err == nil {
		t.Fatal("bounded index preparation bypassed the trusted-source historical gate")
	}
	requireProductionSourceCalendar(t, p, trace, "detector_health", "detector_health_history_order", health)
	requireProductionSourceCalendar(t, p, trace, "dlp_decisions", "dlp_decisions_history_order", dlp)
	var absent bool
	if err := p.admin.QueryRow(ctx, `SELECT to_regclass('public.historical_budget') IS NULL AND to_regclass('public.historical_policy_epochs') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("unprepared sources gained historical owner storage", absent, err)
	}
}
