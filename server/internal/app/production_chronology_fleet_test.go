package app

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Distinct scopes exercise a different cost from thousands of threads on one
// device: scope eligibility and retained chronology must not be rebuilt 8000
// times just to return twenty groups and their exact total.
func newProductionChronologyFleetFixture(t *testing.T) (*observabilityFixture, time.Time, time.Time) {
	t.Helper()
	if os.Getenv("MILVAGO_PRODUCTION_CHRONOLOGY_FLEET") != "1" {
		t.Skip("requires the isolated 8000-scope conversation qualification")
	}
	f, _, _ := newProductionFleetFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	now := time.Now().UTC().Truncate(time.Microsecond)
	for day := 0; day <= 30; day++ {
		prepareFixtureFactDay(t, f.admin, now.AddDate(0, 0, -day))
	}
	if err := initializeRuntimeReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	f.a.config.ProjectorRole = "milvago_projector"
	config := f.admin.Config().Copy()
	config.ConnConfig.User, config.ConnConfig.Password = "milvago_projector", "fixture-projector"
	config.MaxConns, config.MinConns = 2, 0
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for offset := 0; offset < 24000; offset += 500 {
		_, err = f.admin.Exec(ctx, `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector,correlation_id,conversation_id)
 SELECT $1,('40000000-0000-4000-8000-'||lpad(((n-1)/3)::text,12,'0'))::uuid,
 ('d7800000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,
 $2::timestamptz-CASE (n-1)%3 WHEN 0 THEN interval '48 hours' WHEN 1 THEN interval '2 hours' ELSE interval '1 hour' END,
 CASE WHEN (n-1)%3=2 THEN 'response' ELSE 'prompt' END,'chatgpt.com','browser','chrome','observed',1,1,'unknown','conversation',
 CASE WHEN (n-1)%3=2 THEN '' ELSE 'synthetic-fleet-opening' END,
 CASE WHEN (n-1)%3=2 THEN 'synthetic-fleet-thread-'||((n-1)/3)::text ELSE '' END
 FROM generate_series($3::integer,$4::integer) s(n)`, f.org, now, offset+1, offset+500)
		if err != nil {
			t.Fatal("chronology fleet source seed failed", offset, err)
		}
	}
	for pass := 0; ; pass++ {
		if pass >= 500 {
			t.Fatal("chronology fleet did not drain within its bounded batch count")
		}
		result, err := processReadmodelBatch(ctx, pool, f.org, 64, rebuildShadowBuckets)
		if err != nil || result.Deferred != 0 {
			t.Fatal("chronology fleet publication failed", result, err)
		}
		if result.Claimed == 0 {
			break
		}
	}
	for _, table := range []string{"readmodel_conversation_coverage", "readmodel_chronology_coverage"} {
		_, err = f.admin.Exec(ctx, `INSERT INTO public.`+table+`(organization_id,covered_from,covered_to)
 VALUES($1,date_trunc('day',statement_timestamp(),'UTC')-1095*interval '24 hours',date_trunc('day',statement_timestamp(),'UTC')+interval '48 hours')
 ON CONFLICT(organization_id) DO UPDATE SET covered_from=excluded.covered_from,covered_to=excluded.covered_to`, f.org)
		if err != nil {
			t.Fatal(err)
		}
	}
	var scopes, starts int
	if err = f.admin.QueryRow(ctx, `SELECT count(DISTINCT device_id)::integer,count(*)::integer FROM public.readmodel_conversation_starts WHERE organization_id=$1`, f.org).Scan(&scopes, &starts); err != nil || scopes != 8000 || starts != 24000 {
		t.Fatal("chronology fleet did not contain its declared published scopes", scopes, starts, err)
	}
	for _, table := range []string{"shadow_events", "readmodel_conversation_starts", "readmodel_conversation_correlations", "readmodel_work"} {
		if _, err = f.admin.Exec(ctx, `ANALYZE public.`+table); err != nil {
			t.Fatal(err)
		}
	}
	resetProductionPhysicalSQLProfile(t, ctx)
	enableProductionChronologyNestedProfile(t, ctx)
	t.Log("chronology_fleet devices=8000 physical_facts=24000 published_starts=24000 temporal_source_days=31; prepared model, no cold-OS or full month-volume claim")
	return f, now.Add(-12 * time.Hour), now.Add(time.Minute)
}

func assertProductionChronologyFleetPage(t *testing.T, f *observabilityFixture, criteria url.Values, wantPrompts int) {
	t.Helper()
	criteria.Set("provider", "chatgpt.com")
	criteria.Set("limit", "20")
	var trace *dataReadTrace
	if os.Getenv("MILVAGO_PRODUCTION_PHYSICAL_PROFILE") == "1" {
		var restore func()
		trace, restore = traceDataReadFixture(t, f)
		defer restore()
	}
	started := time.Now()
	response := f.call("GET", "/api/shadow/conversations?"+criteria.Encode(), nil, "")
	elapsed := time.Since(started)
	t.Logf("chronology_fleet page_http=%d elapsed=%s", response.Code, elapsed)
	requireHTTP(t, response, 200)
	var page struct {
		Items []ConversationView `json:"items"`
		Total *int               `json:"total"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || len(page.Items) != 20 || page.Total == nil || *page.Total != 8000 {
		t.Fatal("chronology fleet changed the selected page or exact scope total", len(page.Items), page.Total, err)
	}
	for _, item := range page.Items {
		if item.Prompts != wantPrompts || item.Responses != 1 {
			t.Fatal("chronology fleet lost its retained opening or changed filtered counters", item.Prompts, item.Responses)
		}
	}
	if trace != nil {
		explainProductionChronologyFleet(t, f, trace)
	}
	if elapsed > 2*time.Second {
		t.Fatal("prepared 8000-scope conversation page exceeded its two-second qualification gate", elapsed)
	}
}

// The diagnostic emits numeric plan work only, without predicates, parameters
// or source records. It is separate from the preceding HTTP latency gate.
func explainProductionChronologyFleet(t *testing.T, f *observabilityFixture, trace *dataReadTrace) {
	t.Helper()
	trace.Lock()
	queries := append([]*dataReadTraceEntry{}, trace.queries...)
	trace.Unlock()
	for _, entry := range queries {
		if !strings.HasPrefix(entry.sql, "WITH candidate_events") {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		tx, err := tenantTx(ctx, f.a.db, f.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if _, err = tx.Exec(ctx, `SET LOCAL jit=off; SET LOCAL plan_cache_mode=force_custom_plan; SET LOCAL statement_timeout='14s'`); err != nil {
			t.Fatal(err)
		}
		var raw json.RawMessage
		if err = tx.QueryRow(ctx, `EXPLAIN (ANALYZE,BUFFERS,TIMING OFF,FORMAT JSON) `+entry.sql, entry.args...).Scan(&raw); err != nil {
			t.Fatal("fleet plan diagnostic failed", err)
		}
		if len(raw) > 8*1024*1024 {
			t.Fatal("fleet plan exceeded diagnostic bound")
		}
		var plans []struct {
			Plan          map[string]any
			ExecutionTime float64 `json:"Execution Time"`
		}
		if err = json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
			t.Fatal("fleet plan decode failed", err)
		}
		count := 0
		var visit func(map[string]any)
		visit = func(node map[string]any) {
			rows, _ := node["Actual Rows"].(float64)
			loops, _ := node["Actual Loops"].(float64)
			removed, _ := node["Rows Removed by Join Filter"].(float64)
			cte, _ := node["Subplan Name"].(string)
			if count < 128 && (rows*loops > 10000 || removed*loops > 10000 || strings.HasPrefix(cte, "CTE ")) {
				stats := map[string]any{}
				for _, key := range []string{"Node Type", "Join Type", "Subplan Name", "CTE Name", "Plan Rows", "Actual Rows", "Actual Loops", "Rows Removed by Join Filter", "Shared Hit Blocks", "Shared Read Blocks", "Temp Written Blocks"} {
					if v, ok := node[key]; ok {
						stats[key] = v
					}
				}
				encoded, _ := json.Marshal(stats)
				t.Logf("chronology_fleet_plan %s", encoded)
				count++
			}
			children, _ := node["Plans"].([]any)
			for _, child := range children {
				visit(child.(map[string]any))
			}
		}
		visit(plans[0].Plan)
		t.Logf("chronology_fleet_plan sql_ms=%.3f nodes_emitted=%d", plans[0].ExecutionTime, count)
		return
	}
	t.Fatal("fleet diagnostic did not capture its candidate query")
}

func enableProductionChronologyNestedProfile(t *testing.T, ctx context.Context) {
	t.Helper()
	if os.Getenv("MILVAGO_PRODUCTION_CHRONOLOGY_NESTED") != "1" {
		return
	}
	cluster, err := pgx.Connect(ctx, os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL"))
	if err != nil {
		t.Fatal("nested profile fixture unavailable", err)
	}
	defer cluster.Close(ctx)
	var owned bool
	if err = cluster.QueryRow(ctx, `SELECT current_database()='milvago_test' AND current_user='fixture_admin'
 AND inet_server_addr() IN ('127.0.0.1'::inet,'::1'::inet)`).Scan(&owned); err != nil || !owned {
		t.Fatal("nested profile refused a non-fixture administrator", err)
	}
	// The tracer below opens a new runtime connection after this isolated role
	// setting. No source data or parameter values are emitted by the runner.
	if _, err = cluster.Exec(ctx, `ALTER ROLE milvago_runtime SET auto_explain.log_min_duration='20ms'`); err != nil {
		t.Fatal("nested profile could not be enabled", err)
	}
}

func TestReadmodelChronologyFleetScopes(t *testing.T) {
	f, from, to := newProductionChronologyFleetFixture(t)
	if os.Getenv("MILVAGO_PRODUCTION_CHRONOLOGY_STAGES") == "1" {
		filter, err := parseShadowFilter(url.Values{"from": {from.Format(time.RFC3339Nano)}, "to": {to.Format(time.RFC3339Nano)}, "provider": {"chatgpt.com"}})
		if err != nil {
			t.Fatal(err)
		}
		for _, stage := range []struct{ name, expression string }{
			{"candidate_events", "count(*)"},
			{"page_correlations", "count(*)"},
			{"page_identified", "coalesce(sum(length(initial_key)),0)"},
			{"fallback_scopes", "count(*) FILTER(WHERE bulk_available)"},
			{"page_chronology", "coalesce(sum(length(group_key)),0)"},
			{"conversation_keys", "coalesce(sum(length(group_key)),0)"},
		} {
			ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
			tx, err := tenantTx(ctx, f.a.db, f.org)
			if err != nil {
				cancel()
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, `SET LOCAL statement_timeout='5s'; SET LOCAL jit=off; SET LOCAL plan_cache_mode=force_custom_plan`)
			started := time.Now()
			var count int64
			if err == nil {
				err = tx.QueryRow(ctx, legacyConversationPageKeys(filter)+" SELECT "+stage.expression+" FROM "+stage.name, filter.Args...).Scan(&count)
			}
			rollbackReadmodelWork(tx)
			cancel()
			t.Logf("chronology_fleet_stage name=%s elapsed=%s result=%d failed=%t", stage.name, time.Since(started), count, err != nil)
			if err != nil {
				t.Errorf("bounded chronology stage %s failed its five-second diagnostic", stage.name)
			}
		}
		return
	}
	assertProductionChronologyFleetPage(t, f, url.Values{"from": {from.Format(time.RFC3339Nano)}, "to": {to.Format(time.RFC3339Nano)}}, 1)
}
