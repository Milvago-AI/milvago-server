package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestLegacyEventsQueryActualAPIPreservesFiltersAndPageBoundaries(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	const provider = "synthetic.legacy.invalid"
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.events(organization_id,device_id,id,occurred_at,provider,action,source,characters,labels)
 SELECT $1,$2,('70000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$3,$4,
 CASE WHEN n>40 THEN 'blocked' ELSE 'observed' END,'browser',n,'[]' FROM generate_series(1,60)n`, p.org, p.device, at, provider); err != nil {
		t.Fatal(err)
	}
	type page struct {
		Items []Event `json:"items"`
		Next  string  `json:"next_cursor"`
	}
	selection := url.Values{"limit": {"7"}, "provider": {provider}, "action": {"blocked"}, "query": {"legacy"}}
	seen := map[string]bool{}
	for round := 0; round < 5; round++ {
		response := p.as("owner", "GET", "/api/events?"+selection.Encode(), nil)
		requireHTTP(t, response, 200)
		var result page
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		for _, item := range result.Items {
			if seen[item.ID] || item.Provider != provider || item.Action != "blocked" || item.DeviceID != p.device || !item.OccurredAt.Equal(at) {
				t.Fatal("API filter or page boundary changed", item.ID)
			}
			seen[item.ID] = true
		}
		if result.Next == "" {
			break
		}
		selection.Set("cursor", result.Next)
	}
	if len(seen) != 20 {
		t.Fatal("filtered pagination lost or added records", len(seen))
	}
	for _, path := range []string{
		"/api/events?limit=0", "/api/events?limit=101", "/api/events?limit=data:image/png",
		"/api/events?query=" + strings.Repeat("x", 101), "/api/events?provider=" + strings.Repeat("x", 101),
		"/api/events?action=image", "/api/events?cursor=" + url.QueryEscape("data:image/png;base64,AAAA"),
	} {
		if response := p.as("owner", "GET", path, nil); response.Code != 400 {
			t.Fatalf("malformed event selection %q returned HTTP %d", path, response.Code)
		}
	}
	malformed, _ := json.Marshal(map[string]any{"t": at, "i": map[string]string{"image": "synthetic"}, "d": p.device})
	requireHTTP(t, p.as("owner", "GET", "/api/events?cursor="+base64.RawURLEncoding.EncodeToString(malformed), nil), 400)
	response := p.as("owner", "GET", "/api/events?provider="+url.QueryEscape(provider+"' OR true --"), nil)
	requireHTTP(t, response, 200)
	var result page
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || len(result.Items) != 0 {
		t.Fatal("provider value escaped its bound predicate", len(result.Items), err)
	}
}

func TestLegacyEventsQueryNativePlansSeekWithoutRescanningPrefix(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.events(organization_id,device_id,id,occurred_at,provider,action,source,characters,labels)
 SELECT $1,$2,('80000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$3,'synthetic.native.invalid','observed','browser',0,'[]' FROM generate_series(1,12000)n`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `ANALYZE public.events; ANALYZE public.devices`); err != nil {
		t.Fatal(err)
	}
	var diagnostics []byte
	if err := p.admin.QueryRow(ctx, `SELECT jsonb_build_object('indexes',
 (SELECT jsonb_agg(pg_get_indexdef(i.indexrelid)) FROM pg_index i WHERE i.indrelid IN
 (SELECT relid FROM pg_partition_tree('public.events'::regclass))),
 'statistics',(SELECT jsonb_agg(jsonb_build_object('table',c.relname,'tuples',c.reltuples))
 FROM pg_class c WHERE c.oid IN(SELECT relid FROM pg_partition_tree('public.events'::regclass))))`).Scan(&diagnostics); err != nil {
		t.Fatal(err)
	}
	t.Logf("legacy_events_native_catalog %s", diagnostics)
	for modeIndex, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, resume := range []bool{false, true} {
			func() {
				// Exercise the serving principal: the fixture owner bypasses RLS and
				// cannot represent the tenant predicate of the real API query.
				tx, err := tenantTx(ctx, p.a.db, p.org)
				if err != nil {
					t.Fatal(err)
				}
				defer rollbackReadmodelWork(tx)
				if err = boundStorageTransaction(ctx, tx); err != nil {
					t.Fatal(err)
				}
				var originalSort, originalJIT string
				if err = tx.QueryRow(ctx, `SELECT current_setting('enable_sort'),current_setting('jit')`).Scan(&originalSort, &originalJIT); err != nil {
					t.Fatal(err)
				}
				restore, err := legacyEventsReadPlan(ctx, tx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = restore() }()
				if _, err = tx.Exec(ctx, `SET LOCAL plan_cache_mode=`+mode); err != nil {
					t.Fatal(err)
				}
				filter := eventsFilter{Limit: 50}
				if resume {
					filter.CursorTime = at
					filter.CursorID = "80000000-0000-4000-8000-000000006000"
					filter.CursorDevice = p.device
				}
				query, args := legacyEventsQuery(p.org, filter)
				name := fmt.Sprintf("legacy_events_native_%d_%t", modeIndex, resume)
				if _, err = tx.Exec(ctx, `PREPARE `+name+` AS `+query); err != nil {
					t.Fatal(err)
				}
				defer func() { _, _ = tx.Exec(ctx, `DEALLOCATE `+name) }()
				placeholders := make([]string, len(args))
				for index := range args {
					placeholders[index] = fmt.Sprintf("$%d", index+1)
				}
				parameters := append([]any{pgx.QueryExecModeSimpleProtocol}, args...)
				var wire []byte
				if err = tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE `+name+`(`+strings.Join(placeholders, ",")+`)`, parameters...).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var plans []struct {
					Plan map[string]any `json:"Plan"`
				}
				if err = json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
					t.Fatal(err)
				}
				scanned := 0.0
				var walk func(map[string]any)
				walk = func(node map[string]any) {
					relation, _ := node["Relation Name"].(string)
					rows, _ := node["Actual Rows"].(float64)
					loops, _ := node["Actual Loops"].(float64)
					filtered, _ := node["Rows Removed by Filter"].(float64)
					if relation == "events" || strings.HasPrefix(relation, "events_d") || relation == "events_overflow" {
						scanned += (rows + filtered) * loops
					}
					for _, child := range historicalPlanChildren(node) {
						walk(child)
					}
				}
				walk(plans[0].Plan)
				if scanned != 51 {
					t.Fatal("live journal pagination rescanned a prefix instead of seeking51 rows", mode, resume, scanned, string(wire))
				}
				var generic, custom int64
				if err = tx.QueryRow(ctx, `SELECT generic_plans,custom_plans FROM pg_prepared_statements WHERE name=$1`, name).Scan(&generic, &custom); err != nil {
					t.Fatal(err)
				}
				if (mode == "force_generic_plan" && generic == 0) || (mode == "force_custom_plan" && custom == 0) {
					t.Fatal("requested native mode was not used", generic, custom)
				}
				if err = restore(); err != nil {
					t.Fatal("read planner scope was not restored", err)
				}
				var restoredSort, restoredJIT string
				if err = tx.QueryRow(ctx, `SELECT current_setting('enable_sort'),current_setting('jit')`).Scan(&restoredSort, &restoredJIT); err != nil || restoredSort != originalSort || restoredJIT != originalJIT {
					t.Fatal("read planner changed the caller's settings", restoredSort, restoredJIT, err)
				}
				t.Logf("legacy_events_native_seek mode=%s resume=%t physical_events=12000 source_scanned=51 deep_cursor_records=6000 warm_fixture=true cold_storage=false sla_qualification=false", mode, resume)
			}()
		}
	}
}
