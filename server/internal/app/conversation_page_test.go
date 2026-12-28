package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestLegacyConversationPageMetadataBounded(t *testing.T) {
	f, subject, device := privacyFixture(t)
	ctx := context.Background()
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	_, err := f.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,collaborator_id,conversation_id,url)
	 SELECT $1,$2,gen_random_uuid(),$4::timestamptz+i*interval '1 millisecond',CASE WHEN i%2=1 THEN 'prompt' ELSE 'response' END,
	 'claude.ai','chrome','browser','observed',1,42,'unknown',$3,'synthetic-paged-'||((i-1)/2)::text,
	 'https://synthetic.invalid/'||repeat(md5(i::text),30) FROM generate_series(1,16000) i`, f.org, device, subject, base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.admin.Exec(ctx, `VACUUM ANALYZE shadow_events`); err != nil {
		t.Fatal(err)
	}
	trace, restore := traceDataReadFixture(t, f)
	defer restore()
	items, total := readConversationPage(t, f, "?limit=20")
	if len(items) != 20 || total != 8000 {
		t.Fatalf("legacy page/total: %d/%d", len(items), total)
	}
	trace.Lock()
	queries := append([]*dataReadTraceEntry{}, trace.queries...)
	trace.Unlock()
	var query *dataReadTraceEntry
	for _, entry := range queries {
		if strings.HasPrefix(entry.sql, "WITH candidate_events") || strings.HasPrefix(entry.sql, "WITH compact_candidate_groups") {
			query = entry
		}
	}
	if query == nil {
		t.Fatal("missing bounded legacy page query")
	}
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SET LOCAL jit=off; SET LOCAL plan_cache_mode=force_custom_plan`); err != nil {
		t.Fatal(err)
	}
	var raw json.RawMessage
	if err = tx.QueryRow(ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+query.sql, query.args...).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var plans []struct {
		Plan          map[string]any
		ExecutionTime float64 `json:"Execution Time"`
	}
	if err = json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
		t.Fatalf("missing legacy plan: %v", err)
	}
	rows := map[string]float64{"CTE list_page": -1, "CTE page_keys": -1, "CTE compact_candidate_groups": -1, "CTE candidate_events": -1}
	recordPlanSubplanRows(plans[0].Plan, rows)
	pageRows, metadataRows, compactRows, candidateRows := rows["CTE list_page"], rows["CTE page_keys"], rows["CTE compact_candidate_groups"], rows["CTE candidate_events"]
	hits, _ := plans[0].Plan["Shared Hit Blocks"].(float64)
	reads, _ := plans[0].Plan["Shared Read Blocks"].(float64)
	t.Logf("8000 legacy groups: selected=%.0f metadata=%.0f logical=%.0f SQL=%.3fms", pageRows, metadataRows, hits+reads, plans[0].ExecutionTime)
	if pageRows != 21 || metadataRows != 42 || hits+reads > 10000 {
		t.Fatalf("legacy metadata must be bounded by page size: selected=%.0f metadata=%.0f logical=%.0f", pageRows, metadataRows, hits+reads)
	}
	if compactRows != 8000 || candidateRows > 0 {
		t.Fatalf("named routing must store groups without materializing message headers: groups=%.0f headers=%.0f", compactRows, candidateRows)
	}
}

func TestLegacyConversationPageCorrelationAndFilters(t *testing.T) {
	f, subject, device := privacyFixture(t)
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	addThreadEvent(t, f, subject, device, threadEvent{base.Add(-48 * time.Hour), "prompt", "", "synthetic-opening", "observed", ""})
	addThreadEvent(t, f, subject, device, threadEvent{base, "navigation", "synthetic-thread", "synthetic-opening", "observed", ""})
	id := addThreadEvent(t, f, subject, device, threadEvent{base.Add(time.Second), "response", "synthetic-thread", "", "observed", ""})
	setModel(t, f, id, "Synthetic selected model", "")
	for _, criteria := range []string{"", "&kind=response", "&model=Synthetic+selected+model"} {
		items, total := readConversationPage(t, f, "?limit=20"+criteria)
		if len(items) != 1 || total != 1 || items[0].Key != "conv:synthetic-thread" || items[0].Prompts != 0 || items[0].Responses != 1 {
			t.Fatalf("record-filtered counters changed for %q: %d/%d %+v", criteria, len(items), total, items)
		}
	}
	items, total := readConversationPage(t, f, "?limit=20&kind=navigation")
	if len(items) != 0 || total != 0 {
		t.Fatal("a navigation-only filtered group became a conversation")
	}
}

func TestLegacyConversationPageStorageIsolation(t *testing.T) {
	f, subject, device := privacyFixture(t)
	ctx := context.Background()
	now := time.Now().UTC().Add(-time.Minute)
	addThreadEvent(t, f, subject, device, threadEvent{now, "prompt", "synthetic-correlated", "synthetic-correlation", "observed", ""})
	var safe int
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname='public' AND p.proname IN ('milvago_conversation_candidates','milvago_conversation_correlation_keys','milvago_conversation_correlation_bulk_keys','milvago_conversation_scope_headers','milvago_conversation_chronology_ready','milvago_conversation_chronology_keys','milvago_conversation_chronology_members','milvago_conversation_chronology_bulk_keys','milvago_conversation_chronology_bulk_members','milvago_conversation_chronology_bulk_projection')
	 AND p.provolatile='s' AND p.proisstrict AND NOT p.prosecdef
	 AND p.proconfig @> ARRAY['search_path=pg_catalog, public','enable_sort=off']
	 AND NOT EXISTS(SELECT 1 FROM aclexplode(p.proacl) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE')
	 AND NOT has_function_privilege('milvago_lookup',p.oid,'EXECUTE') AND has_function_privilege($1,p.oid,'EXECUTE')`, f.a.config.RuntimeRole).Scan(&safe); err != nil || safe != 10 {
		t.Fatalf("unsafe page functions: %d (%v)", safe, err)
	}
	for _, tenant := range []string{f.org, "00000000-0000-4000-8000-000000000011"} {
		tx, err := tenantTx(ctx, f.a.db, tenant)
		if err != nil {
			t.Fatal(err)
		}
		want := 0
		if tenant == f.org {
			want = 1
		}
		for _, query := range []string{
			`SELECT count(*) FROM public.milvago_conversation_correlation_keys($1,$2,'browser','chrome','claude.ai',ARRAY['synthetic-correlation'])`,
			`SELECT count(*) FROM public.milvago_conversation_scope_headers($1,$2,'browser','chrome','claude.ai')`,
		} {
			var count int
			if err = tx.QueryRow(ctx, query, f.org, device).Scan(&count); err != nil || count != want {
				tx.Rollback(ctx)
				t.Fatalf("populated tenant boundary: %d (%v)", count, err)
			}
		}
		tx.Rollback(ctx)
	}
}

func TestLegacyConversationPageQuietInterval(t *testing.T) {
	f, subject, device := privacyFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	addThreadEvent(t, f, subject, device, threadEvent{now.Add(-48 * time.Hour), "prompt", "quiet", "upload", "observed", ""})
	empty := "/api/shadow/conversations?from=" + now.Add(-time.Hour).Format(time.RFC3339) + "&to=" + now.Format(time.RFC3339)
	for _, suffix := range []string{"", "&offset=100"} {
		w := f.call("GET", empty+suffix, nil, "")
		requireHTTP(t, w, 200)
		var list struct {
			Total *int
			Items []ConversationView
			Next  *string `json:"next_cursor"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || list.Total == nil || *list.Total != 0 || list.Items == nil || len(list.Items) != 0 || list.Next == nil || *list.Next != "" {
			t.Fatal("unexpected response for a quiet interval", err)
		}
	}
	requireHTTP(t, f.call("GET", empty+"&cursor=broken", nil, ""), 400)
	// A file with a matching text outside the reporting day is not an
	// independent request. An unrelated upload still counts on its own.
	addAttachmentRecord(t, f, subject, device, now.Add(-time.Minute), "upload", nil)
	addAttachmentRecord(t, f, subject, device, now.Add(-2*time.Minute), "unmatched", nil)
	for _, days := range []int{1, 7, 30} {
		from := now.AddDate(0, 0, -days)
		w := f.call("GET", "/api/shadow/cartography?from="+from.Format(time.RFC3339)+"&to="+now.Format(time.RFC3339), nil, "")
		requireHTTP(t, w, 200)
		var report struct{ Totals struct{ Requests int } }
		want := 2
		if days == 1 {
			want = 1
		}
		if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil || report.Totals.Requests != want {
			t.Fatalf("map for %d days returned %d requests, want %d (%v)", days, report.Totals.Requests, want, err)
		}
	}
	w := f.call("GET", "/api/overview", nil, "")
	requireHTTP(t, w, 200)
	var result struct{ Events int }
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Events != 1 {
		t.Fatal("unexpected dashboard count", result.Events, err)
	}
}

// Only the subplans already present in rows are recorded.
func recordPlanSubplanRows(node map[string]any, rows map[string]float64) {
	name, _ := node["Subplan Name"].(string)
	if _, wanted := rows[name]; wanted {
		rows[name], _ = node["Actual Rows"].(float64)
	}
	children, _ := node["Plans"].([]any)
	for _, child := range children {
		recordPlanSubplanRows(child.(map[string]any), rows)
	}
}
