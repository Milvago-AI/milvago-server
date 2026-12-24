package app

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// This preflight isolates live cache reconstruction over populated day models.
// Its historical rows are synthetic: only the concurrent arrivals use the real
// HTTP admission and custody path. The physical month remains a separate gate.
func TestProductionSyntheticMonthLiveReadmodels(t *testing.T) {
	keepPresenceCache(t)
	if os.Getenv("MILVAGO_PRODUCTION_SYNTHETIC_MONTH_LIVE") != "1" {
		t.Skip("requires isolated live traffic over synthetic historical models")
	}
	deadline := 5 * time.Minute
	if productionMonthLoadScale(t) > 1 {
		deadline = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	f, credentials, devices := newProductionFleetFixture(t)
	if _, err := f.admin.Exec(ctx, `UPDATE settings SET retention_days=31 WHERE organization_id=$1`, f.org); err != nil {
		t.Fatal(err)
	}
	if err := initializeRuntimeReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	f.a.config.ProjectorRole = "milvago_projector"
	var today time.Time
	var catalogue int64
	if err := f.admin.QueryRow(ctx, `SELECT date_trunc('day',clock_timestamp(),'UTC'),(SELECT max(revision) FROM detection_catalogs)`).Scan(&today, &catalogue); err != nil {
		t.Fatal(err)
	}
	for day := 0; day <= 31; day++ {
		prepareFixtureFactDay(t, f.admin, today.AddDate(0, 0, -day))
	}
	host := productionPresenceProvider(t, f, catalogue)
	seedProductionSyntheticMonthReadmodels(t, ctx, f, host, today)
	// Represent already maintained historical models. This explicit setup does
	// not establish the behavior of cold or stale-statistics physical history.
	for _, parent := range readmodelStatisticsParents {
		if err := analyzeReadmodelParent(ctx, f.admin, parent); err != nil {
			t.Fatal(err)
		}
	}
	if single, inline := os.Getenv("MILVAGO_PRODUCTION_SINGLE_FRAGMENT_CALL") == "1", os.Getenv("MILVAGO_PRODUCTION_INLINE_FRAGMENTS") == "1"; single || inline {
		// Change only the owned diagnostic database. The physical qualification
		// and delivered migration retain the production implementation.
		definition := strings.ReplaceAll(readmodelAccountsReadsSQL, "\r\n", "\n")
		const startMarker = "FROM generate_series(date_trunc('day',lower_bound,'UTC'),"
		const endMarker = "WHERE calendar.day<upper_bound AND (history_build IS NULL OR calendar.day<full_from OR calendar.day>=today) AND f.provider<>ALL(excluded)"
		start := strings.Index(definition, startMarker)
		if start < 0 || strings.Count(definition, startMarker) != 1 {
			t.Fatal("single-call experiment cannot identify the calendar dispatcher")
		}
		end := strings.Index(definition[start:], endMarker)
		if end < 0 {
			t.Fatal("single-call experiment cannot identify the calendar predicate")
		}
		replacement := "FROM public.read_presence_fragments(tenant,'',lower_bound,upper_bound) f\n WHERE f.provider<>ALL(excluded)"
		if inline {
			fragments, err := presenceFragmentRowsSQL()
			if err != nil {
				t.Fatal(err)
			}
			fragments = strings.NewReplacer("host=''", "true", "=host", "=''", ".retention_days=days", ".retention_days=data_days", ".retention_days<>days", ".retention_days<>data_days").Replace(strings.TrimSuffix(strings.TrimSpace(fragments), ";"))
			replacement = "FROM (" + fragments + ") f(device_id,provider,bucket_start,window_end,grain,visits,blocked,first_seen,last_seen)\n WHERE f.provider<>ALL(excluded)"
		}
		definition = definition[:start] + replacement + definition[start+end+len(endMarker):]
		if _, err := f.admin.Exec(ctx, definition); err != nil {
			t.Fatal("single-call diagnostic database override failed", err)
		}
		t.Logf("synthetic_month_single_fragment_call=%t inline_fragments=%t; diagnostic-only SQL override, production source unchanged", single, inline)
	}
	if os.Getenv("MILVAGO_PRODUCTION_STATE_PLAN") == "1" {
		if os.Getenv("MILVAGO_PRODUCTION_HISTORY_STATE_PLAN") == "1" {
			at := time.Now().UTC().Add(-time.Second)
			seedProductionSyntheticReadmodelDay(t, ctx, f, host, today, at, at)
			for _, parent := range readmodelStatisticsParents {
				if err := analyzeReadmodelParent(ctx, f.admin, parent); err != nil {
					t.Fatal(err)
				}
			}
			t.Log("state_plan current_day_provider_rows=8000 current_private_key_rows=8000; synthetic current model, source_not_seeded")
			if os.Getenv("MILVAGO_PRODUCTION_HISTORY_DIRTY_PLAN") == "1" {
				for first := 0; first < 800; first += 400 {
					if _, err := f.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector)
 SELECT $1,('40000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,('d7000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$2::timestamptz,'navigation',$3,'browser','chrome','observed',1,0,'unknown','presence'
 FROM generate_series($4::integer,$5::integer)n`, f.org, time.Now().UTC().Add(-time.Second), host, first, first+399); err != nil {
						t.Fatal(err)
					}
				}
				t.Log("state_plan dirty_device_hours=800 current_physical_facts=800; committed source/outbox path, historical_source_not_seeded")
			}
		}
		logProductionPresenceStatePlan(t, ctx, f, today, host)
		return
	}
	t.Log("synthetic_month_preflight historical_source_rows=0 represented_visits=1920000 maintained_parent_statistics=true; not physical retention or capacity evidence")
	connection, err := url.Parse(f.a.config.MigrationURL)
	if err != nil {
		t.Fatal(err)
	}
	connection.User = url.UserPassword("milvago_projector", "fixture-projector")
	work, stop := context.WithCancel(ctx)
	finished := make(chan error, 1)
	var warnings atomic.Int64
	go func() {
		finished <- RunReadmodelProjector(work, Config{Role: RoleProjector, DatabaseURL: connection.String(), ProjectorRole: "milvago_projector", ProjectorConnections: 2}, slog.New(productionProjectionWarnings{&warnings}))
	}()
	defer func() {
		stop()
		select {
		case err := <-finished:
			if err != nil {
				t.Error("synthetic-history projector failed", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("synthetic-history projector did not stop")
		}
		if count := warnings.Load(); count != 0 {
			t.Errorf("synthetic-history projector reported %d warnings", count)
		}
	}()
	if err = f.a.OpenServingPools(ctx); err != nil {
		t.Fatal(err)
	}
	defer f.a.CloseServingPools()
	qualifyMonthMixedReaders(t, ctx, f, host, 1920000, 240000, credentials, devices, catalogue, 0)
}

// Inspect the exact static aggregate SELECT, outside the PL/pgSQL wrapper that
// otherwise hides its nodes from EXPLAIN. Only numeric plan metadata is logged.
func logProductionPresenceStatePlan(t *testing.T, ctx context.Context, f *observabilityFixture, today time.Time, host string) {
	t.Helper()
	definition := strings.ReplaceAll(readmodelAccountsReadsSQL, "\r\n", "\n")
	_, body, started := strings.Cut(definition, "RETURN QUERY ")
	query, _, ended := strings.Cut(body, ";\nEND $state$;")
	if !started || !ended {
		t.Fatal("cannot identify the aggregate diagnostic statement")
	}
	anchor := time.Now().UTC()
	args := []any{f.org, anchor.AddDate(0, 0, -31), anchor, anchor.AddDate(0, 0, -90)}
	historyExpression := "NULL::uuid"
	daysExpression := "NULL::timestamptz[]"
	if os.Getenv("MILVAGO_PRODUCTION_HISTORY_STATE_PLAN") == "1" {
		var built bool
		if err := f.admin.QueryRow(ctx, `SELECT public.rebuild_presence_history($1,31,90)`, f.org).Scan(&built); err != nil || !built {
			t.Fatal("active history plan could not prepare its complete base", built, err)
		}
		var build string
		if err := f.admin.QueryRow(ctx, `SELECT public.current_presence_history($1,31,90)::text`, f.org).Scan(&build); err != nil {
			t.Fatal(err)
		}
		historyExpression = "$5::uuid"
		args = append(args, build)
		daysExpression = "$6::timestamptz[]"
		args = append(args, []time.Time{anchor.AddDate(0, 0, -31).Truncate(24 * time.Hour), anchor.Truncate(24 * time.Hour)})
		t.Log("state_plan history_base_active=true; complete UTC business/key sets, unchanged rolling edges")
	}
	query = strings.NewReplacer(
		"history_days", daysExpression,
		"history_build", historyExpression, "full_from", "date_trunc('day',$3::timestamptz,'UTC')-interval '30 days'", "today", "date_trunc('day',$3::timestamptz,'UTC')",
		"read_presence_platform_state.identity_days", "90",
		"identity_days<", "90<", "(identity_days-1)", "(90-1)",
		"tenant", "$1::uuid", "lower_bound", "$2::timestamptz", "upper_bound", "$3::timestamptz",
		"requested_to", "$3::timestamptz", "identity_cutoff", "$4::timestamptz", "data_days", "31",
		"window_width", "interval '31 days'", "identity_width", "interval '31 days'",
		"schedule_end", "($3::timestamptz+interval '4 seconds')", "identity_days*", "90*",
		"min_devices", "0", "excluded", "ARRAY[]::text[]",
	).Replace(query)
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SET LOCAL enable_nestloop=off; SET LOCAL enable_sort=off; SET LOCAL jit=off; SET LOCAL work_mem='32MB'`); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	err = tx.QueryRow(ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+query, args...).Scan(&raw)
	if err != nil || len(raw) > 1048576 {
		t.Fatal("bounded aggregate plan failed", err)
	}
	if os.Getenv("MILVAGO_PRODUCTION_HISTORY_STATE_PLAN") == "1" {
		if _, err := tx.Exec(ctx, `SELECT set_config('milvago.identity_retained_after','-infinity',true)`); err != nil {
			t.Fatal(err)
		}
		var visits, blocked, devices, accounts int
		if err := tx.QueryRow(ctx, `SELECT visits,blocked,devices,accounts FROM public.read_presence_platform_state($1,statement_timestamp()-interval '31 days',statement_timestamp(),90,0,ARRAY[]::text[]) WHERE provider=$2`, f.org, host).Scan(&visits, &blocked, &devices, &accounts); err != nil {
			t.Fatal(err)
		}
		wantVisits, wantBlocked := 1984000, 248000
		if os.Getenv("MILVAGO_PRODUCTION_HISTORY_DIRTY_PLAN") == "1" {
			wantVisits = 1978400
			wantBlocked = 247200
		}
		if visits != wantVisits || blocked != wantBlocked || devices != 8000 || accounts != 8000 {
			t.Fatal("diagnostic source/clean/base union changed exact platform state", visits, blocked, devices, accounts)
		}
		t.Logf("state_plan_exact visits=%d blocked=%d devices=%d accounts=%d", visits, blocked, devices, accounts)
		hybrid, extractErr := presenceFragmentRowsSQL()
		if extractErr != nil {
			t.Fatal(extractErr)
		}
		hybrid = strings.NewReplacer("host=''", "true", "=host", "=''", ".retention_days=days", ".retention_days=31", ".retention_days<>days", ".retention_days<>31",
			"tenant", "$1::uuid", "lower_bound", "$2::timestamptz", "upper_bound", "$3::timestamptz").Replace(hybrid)
		var detail []byte
		if err = tx.QueryRow(ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+hybrid, f.org, anchor.Truncate(24*time.Hour), anchor).Scan(&detail); err != nil || len(detail) > 1048576 {
			t.Fatal("bounded current-day fragment plan failed", err)
		}
		var plans []map[string]any
		if err = json.Unmarshal(detail, &plans); err != nil || len(plans) != 1 {
			t.Fatal("invalid current-day fragment plan", err)
		}
		t.Logf("fragment_plan planning_ms=%v execution_ms=%v", plans[0]["Planning Time"], plans[0]["Execution Time"])
		var walk func(map[string]any)
		var daySetWork float64
		walk = func(node map[string]any) {
			relation, _ := node["Relation Name"].(string)
			cte, _ := node["CTE Name"].(string)
			if cte == "day_rows" || cte == "clean_days" || cte == "clean_hours" {
				metadata := map[string]any{}
				for _, key := range []string{"Node Type", "CTE Name", "Actual Rows", "Actual Loops", "Actual Total Time", "Rows Removed by Filter"} {
					metadata[key] = node[key]
				}
				line, marshalErr := json.Marshal(metadata)
				if marshalErr != nil {
					t.Fatal(marshalErr)
				}
				t.Logf("fragment_reused_set %s", line)
				if cte == "day_rows" || cte == "clean_days" {
					rows, _ := node["Actual Rows"].(float64)
					removed, _ := node["Rows Removed by Filter"].(float64)
					loops, _ := node["Actual Loops"].(float64)
					daySetWork += (rows + removed) * loops
				}
			}
			if strings.HasPrefix(relation, "readmodel_presence_days_h") || strings.HasPrefix(relation, "readmodel_presence_day_buckets_h") {
				metadata := map[string]any{}
				for _, key := range []string{"Node Type", "Relation Name", "Index Name", "Actual Rows", "Actual Loops", "Actual Total Time", "Rows Removed by Filter", "Heap Fetches", "Shared Hit Blocks", "Shared Read Blocks"} {
					metadata[key] = node[key]
				}
				line, marshalErr := json.Marshal(metadata)
				if marshalErr != nil {
					t.Fatal(marshalErr)
				}
				t.Logf("fragment_model_scan %s", line)
			}
			children, _ := node["Plans"].([]any)
			for _, child := range children {
				if nested, ok := child.(map[string]any); ok {
					walk(nested)
				}
			}
		}
		if node, ok := plans[0]["Plan"].(map[string]any); ok {
			walk(node)
		} else {
			t.Fatal("fragment plan has no root")
		}
		t.Logf("fragment_plan day_set_tuple_visits=%.0f", daySetWork)
		if os.Getenv("MILVAGO_PRODUCTION_HISTORY_DIRTY_PLAN") == "1" && daySetWork > 64000 {
			t.Error("current-day reconstruction repeatedly scanned its shared clean-day set")
		}
	}
	var roots []map[string]any
	if err = json.Unmarshal(raw, &roots); err != nil || len(roots) != 1 {
		t.Fatal("invalid aggregate plan", err)
	}
	var nodes []map[string]any
	var visit func(map[string]any)
	visit = func(node map[string]any) {
		metadata := map[string]any{}
		for _, key := range []string{"Node Type", "Relation Name", "CTE Name", "Actual Rows", "Actual Loops", "Actual Total Time", "Shared Hit Blocks", "Shared Read Blocks", "Temp Read Blocks", "Temp Written Blocks"} {
			metadata[key] = node[key]
		}
		elapsed, _ := node["Actual Total Time"].(float64)
		loops, _ := node["Actual Loops"].(float64)
		metadata["inclusive_ms"] = elapsed * loops
		nodes = append(nodes, metadata)
		children, _ := node["Plans"].([]any)
		for _, child := range children {
			if nested, ok := child.(map[string]any); ok {
				visit(nested)
			}
		}
	}
	root, ok := roots[0]["Plan"].(map[string]any)
	if !ok {
		t.Fatal("aggregate plan has no root")
	}
	visit(root)
	if os.Getenv("MILVAGO_PRODUCTION_HISTORY_STATE_PLAN") == "1" {
		var scanned float64
		for _, node := range nodes {
			relation, _ := node["Relation Name"].(string)
			if strings.HasPrefix(relation, "readmodel_presence_account_days_h") || strings.HasPrefix(relation, "readmodel_presence_account_day_buckets_h") {
				rows, _ := node["Actual Rows"].(float64)
				loops, _ := node["Actual Loops"].(float64)
				scanned += rows * loops
			}
		}
		t.Logf("state_plan account_day_rows_read=%.0f maximum_current_edge_rows=16000", scanned)
		if scanned > 16000 {
			t.Error("current aggregate scanned closed historical account sets already held by its base")
		}
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i]["inclusive_ms"].(float64) > nodes[j]["inclusive_ms"].(float64) })
	t.Logf("state_plan planning_ms=%v execution_ms=%v", roots[0]["Planning Time"], roots[0]["Execution Time"])
	for _, node := range nodes[:min(30, len(nodes))] {
		line, err := json.Marshal(node)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("state_plan_node %s", line)
	}
}
