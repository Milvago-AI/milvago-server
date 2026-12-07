package app

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type conversationCalendarPlanTrace struct {
	sync.Mutex
	query string
	args  []any
}

func (c *conversationCalendarPlanTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "SELECT d.day FROM public.conversation_global_source_bounds(") {
		c.Lock()
		c.query, c.args = data.SQL, append([]any{}, data.Args...)
		c.Unlock()
	}
	return ctx
}

func (*conversationCalendarPlanTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func TestConversationGlobalCalendarSelectionAvoidsUnnecessaryJIT(t *testing.T) {
	p, pool := newConversationGlobalCoverageFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	trace := &conversationCalendarPlanTrace{}
	config := pool.Config().Copy()
	config.MaxConns, config.MinConns = 1, 0
	config.ConnConfig.Tracer = trace
	traced, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(traced.Close)
	if day, err := nextConversationGlobalBackfillDay(ctx, traced, p.org); err != nil || day.IsZero() {
		t.Fatal("real calendar selector did not return its bounded fixture day", day, err)
	}
	trace.Lock()
	query, args := trace.query, append([]any{}, trace.args...)
	trace.Unlock()
	if len(query) == 0 || len(query) > 8192 || len(args) != 1 {
		t.Fatal("real calendar query capture is missing or unbounded")
	}
	tx, err := beginReadmodelWork(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var held bool
	if err = tx.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal("calendar plan did not retain its source scope", held, err)
	}
	var threshold float64
	var bounds int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.conversation_global_source_bounds($1)`, p.org).Scan(&bounds); err != nil || bounds != 1 {
		t.Fatal("calendar did not return exactly one physical-source interval", bounds, err)
	}
	if err = tx.QueryRow(ctx, `SELECT current_setting('jit_above_cost')::double precision`).Scan(&threshold); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err = tx.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query, args...).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var plans []struct {
		Plan struct {
			Cost float64 `json:"Total Cost"`
		} `json:"Plan"`
		ExecutionMS float64 `json:"Execution Time"`
		JIT         struct {
			Functions int `json:"Functions"`
			Timing    struct {
				Total float64 `json:"Total"`
			} `json:"Timing"`
		} `json:"JIT"`
	}
	if len(raw) > 256*1024 || json.Unmarshal(raw, &plans) != nil || len(plans) != 1 {
		t.Fatal("invalid or oversized calendar plan")
	}
	plan := plans[0]
	t.Logf("calendar_selection_plan estimated_cost=%.3f jit_threshold=%.3f execution_ms=%.3f jit_functions=%d jit_total_ms=%.3f actual_query_and_projector_role=true",
		plan.Plan.Cost, threshold, plan.ExecutionMS, plan.JIT.Functions, plan.JIT.Timing.Total)
	if threshold > 0 && (plan.Plan.Cost >= threshold || plan.JIT.Functions != 0) {
		t.Error("bounded calendar metadata was estimated as a large analytic query")
	}
}
