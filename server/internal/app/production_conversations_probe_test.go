package app

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Keep at most the eight preflight statements. Timed traffic disables capture;
// no ingest bodies, session values or unbounded query history are retained.
type productionConversationTrace struct {
	dataReadTrace
	active atomic.Bool
}

func (trace *productionConversationTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if !trace.active.Load() || len(data.SQL) > 256*1024 || len(data.Args) > 32 ||
		!(strings.HasPrefix(data.SQL, "WITH compact_candidate_groups") || strings.HasPrefix(data.SQL, "WITH candidate_events")) {
		return ctx
	}
	entry := &dataReadTraceEntry{sql: data.SQL, args: append([]any{}, data.Args...), start: time.Now()}
	return context.WithValue(ctx, dataReadTraceKey{}, entry)
}
func (trace *productionConversationTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if !trace.active.Load() {
		return
	}
	entry, _ := ctx.Value(dataReadTraceKey{}).(*dataReadTraceEntry)
	if entry == nil {
		return
	}
	entry.elapsed = time.Since(entry.start)
	trace.Lock()
	defer trace.Unlock()
	if len(trace.queries) < 8 {
		trace.queries = append(trace.queries, entry)
	} else {
		copy(trace.queries, trace.queries[1:])
		trace.queries[7] = entry
	}
}
func (trace *productionConversationTrace) stop() { trace.active.Store(false) }
func (trace *productionConversationTrace) query(label string) *dataReadTraceEntry {
	prefix := "WITH compact_candidate_groups"
	if label == "browser" {
		prefix = "WITH candidate_events"
	} else if label != "period" {
		return nil
	}
	trace.Lock()
	defer trace.Unlock()
	var entry *dataReadTraceEntry
	for _, candidate := range trace.queries {
		if strings.HasPrefix(candidate.sql, prefix) {
			entry = candidate
		}
	}
	return entry
}
func traceProductionConversationsFixture(t *testing.T, f *observabilityFixture) (*productionConversationTrace, func()) {
	t.Helper()
	original := f.a.db
	config := original.Config()
	trace := &productionConversationTrace{}
	trace.active.Store(true)
	config.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	f.a.db = pool
	return trace, func() { trace.stop(); f.a.db = original; pool.Close() }
}

// This endpoint exists only in the test binary. It uses the same session,
// permission, privacy/source pins and planner settings as the actual list.
func installProductionConversationsSQLPlan(f *observabilityFixture, get func(string) *dataReadTraceEntry) {
	f.a.console("GET /api/conversation-sql-probe-plan", permEventsRead, func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
		if err := requireIndividual(r); err != nil {
			return err
		}
		if err := pinConversationGlobalSourceNowait(r.Context(), tx, s.OrganizationID); err != nil {
			return err
		}
		entry := get(r.URL.Query().Get("label"))
		until := time.Now().Add(2 * time.Second)
		for entry == nil && time.Now().Before(until) && productionMixedWait(r.Context(), time.Now().Add(20*time.Millisecond)) {
			entry = get(r.URL.Query().Get("label"))
		}
		if entry == nil {
			return fmt.Errorf("SQL probe query is not captured")
		}
		if _, err := tx.Exec(r.Context(), `SET LOCAL jit=off; SET LOCAL plan_cache_mode=force_custom_plan`); err != nil {
			return err
		}
		if strings.HasPrefix(entry.sql, "WITH compact_candidate_groups") {
			if _, err := tx.Exec(r.Context(), `SET LOCAL enable_sort=off`); err != nil {
				return err
			}
		}
		planOnly := r.URL.Query().Get("plan_only") == "1"
		prefix := `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `
		if planOnly {
			prefix = `EXPLAIN (VERBOSE,FORMAT JSON) `
		}
		var raw []byte
		if err := tx.QueryRow(r.Context(), prefix+entry.sql, entry.args...).Scan(&raw); err != nil {
			return err
		}
		if len(raw) > 2*1024*1024 {
			return fmt.Errorf("SQL probe plan exceeds diagnostic bound")
		}
		var plans []map[string]any
		if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
			return fmt.Errorf("invalid SQL probe plan")
		}
		nodes := []map[string]any{}
		var visit func(map[string]any)
		visit = func(node map[string]any) {
			if len(nodes) >= 1000 {
				return
			}
			loops, _ := node["Actual Loops"].(float64)
			if planOnly || loops > 0 || node["Subplan Name"] == "CTE candidate_events" {
				value := map[string]any{}
				for _, key := range []string{"Node Type", "Strategy", "Subplan Name", "Relation Name", "Index Name", "Plan Rows", "Actual Rows", "Actual Loops", "Plan Width", "Shared Hit Blocks", "Shared Read Blocks", "Temp Read Blocks", "Temp Written Blocks", "Heap Fetches", "Rows Removed by Filter", "Actual Total Time", "Index Cond", "Filter"} {
					if v, ok := node[key]; ok {
						value[key] = v
					}
				}
				nodes = append(nodes, value)
			}
			children, _ := node["Plans"].([]any)
			for _, child := range children {
				if n, ok := child.(map[string]any); ok {
					visit(n)
				}
			}
		}
		root, ok := plans[0]["Plan"].(map[string]any)
		if !ok {
			return fmt.Errorf("missing SQL probe plan root")
		}
		visit(root)
		reply(w, http.StatusOK, map[string]any{"plan_only": planOnly, "execution_ms": plans[0]["Execution Time"], "nodes": nodes})
		return nil
	})
}

func productionEnduranceConversationPreflight(t *testing.T, ctx context.Context, f *observabilityFixture, origin string, base time.Time) bool {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	period := "&from=" + url.QueryEscape(base.Format(time.RFC3339)) + "&to=" + url.QueryEscape(base.Add(12*time.Hour).Format(time.RFC3339))
	cases := []struct {
		label, path string
		size        int
	}{{"period", "/api/shadow/conversations?limit=25&count=1" + period, 25}}
	if Edition != "community" {
		cases = append(cases, struct {
			label, path string
			size        int
		}{"browser", "/api/shadow/conversations?view=browser&limit=50&count=1" + period, 50})
	}
	valid := true
	for _, row := range cases {
		for n := 0; n < 4; n++ {
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+row.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			request.AddCookie(f.owner)
			request.Header.Set("Origin", f.a.config.AppURL)
			began := time.Now()
			response, err := client.Do(request)
			if err != nil {
				t.Errorf("endurance_preflight label=%s transport_error=%v", row.label, err)
				valid = false
				break
			}
			raw, readErr := io.ReadAll(io.LimitReader(response.Body, 256*1024+1))
			response.Body.Close()
			var body struct {
				Total *int              `json:"total"`
				Items []json.RawMessage `json:"items"`
				Code  string            `json:"code"`
				Error string            `json:"error"`
			}
			decodeErr := json.Unmarshal(raw, &body)
			t.Logf("endurance_preflight label=%s request=%d status=%d elapsed_ms=%.3f", row.label, n, response.StatusCode, float64(time.Since(began).Microseconds())/1000)
			if readErr != nil || len(raw) > 256*1024 || response.StatusCode != http.StatusOK || decodeErr != nil || body.Total == nil || *body.Total != 8000 || len(body.Items) != row.size {
				t.Errorf("endurance_preflight label=%s invalid_response status=%d items=%d code=%s error=%s", row.label, response.StatusCode, len(body.Items), body.Code, body.Error)
				valid = false
				break
			}
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/api/conversation-sql-probe-plan?plan_only=1&label="+row.label, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(f.owner)
		request.Header.Set("Origin", f.a.config.AppURL)
		response, err := client.Do(request)
		if err != nil {
			t.Errorf("endurance_preflight label=%s plan_error=%v", row.label, err)
			valid = false
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(response.Body, 256*1024+1))
		response.Body.Close()
		if readErr != nil || len(raw) > 256*1024 || response.StatusCode != http.StatusOK {
			t.Errorf("endurance_preflight label=%s estimated_plan_failed status=%d", row.label, response.StatusCode)
			valid = false
			continue
		}
		t.Logf("endurance_preflight_plan label=%s summary=%s", row.label, raw)
	}
	return valid
}

func TestProductionConversationTraceBoundedAndDisabled(t *testing.T) {
	trace := &productionConversationTrace{}
	trace.active.Store(true)
	background := context.Background()
	for _, data := range []pgx.TraceQueryStartData{
		{SQL: "INSERT INTO public.shadow_events VALUES ('synthetic')"},
		{SQL: "WITH compact_candidate_groups " + strings.Repeat("x", 256*1024)},
		{SQL: "WITH candidate_events SELECT $1", Args: make([]any, 33)},
	} {
		ctx := trace.TraceQueryStart(background, nil, data)
		trace.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{})
	}
	if len(trace.queries) != 0 {
		t.Fatal("ingest or oversized statements were retained")
	}
	for n := 0; n < 100; n++ {
		args := []any{n}
		ctx := trace.TraceQueryStart(background, nil, pgx.TraceQueryStartData{SQL: "WITH compact_candidate_groups SELECT $1", Args: args})
		args[0] = "changed after submission"
		trace.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{})
	}
	if len(trace.queries) != 8 || trace.queries[0].args[0] != 92 || trace.queries[7].args[0] != 99 {
		t.Fatal("preflight tracing lost its fixed bound or captured mutable arguments")
	}
	late := trace.TraceQueryStart(background, nil, pgx.TraceQueryStartData{SQL: "WITH candidate_events SELECT 1"})
	trace.stop()
	trace.TraceQueryEnd(late, nil, pgx.TraceQueryEndData{})
	after := trace.TraceQueryStart(background, nil, pgx.TraceQueryStartData{SQL: "WITH candidate_events SELECT 2"})
	trace.TraceQueryEnd(after, nil, pgx.TraceQueryEndData{})
	if after != background || len(trace.queries) != 8 || trace.query("browser") != nil || trace.query("unknown") != nil {
		t.Fatal("timed traffic kept tracing after the preflight")
	}
}
