package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestDLPInteractiveBoundedContinuationAndOlderHistoricalAccess(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	prepareHistoricalBootstrapSources(t, p)
	if err := resumeDLPStorage(ctx, p.admin, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize(), 40); err != nil {
		t.Fatal(err)
	}
	// This synthetic tenant starts with a long retention policy. Clear the
	// fixture's default-policy transition before any of its DLP rows are seeded.
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `UPDATE public.settings SET retention_days=365 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE public.conversation_read_floors SET retained_after=clock_timestamp()-interval '365 days' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	config := historicalBootstrapFixtureConfig(p)
	config.HistoricalDLP = true
	if err = initializeHistoricalBootstrap(ctx, p.admin, config); err != nil {
		t.Fatal(err)
	}
	configureHistoricalServingFixture(t, p)
	p.a.config.HistoricalDLP = true
	if err = p.a.OpenHistoricalServing(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy)
 VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	today := historicalUTCDay(time.Now())
	recent := today.Add(-22 * time.Hour)
	older := today.Add(-36 * 24 * time.Hour)
	payload := "[" + historicalDLPResultDecision + "]"
	if _, err = p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at)
 SELECT $1,CASE WHEN n=0 THEN '00000000-0000-0000-0000-000000000000'::uuid ELSE ('00000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid END,
 CASE WHEN n<385 THEN $2::timestamptz-interval '2 days' ELSE $2::timestamptz END,
 'browser',repeat('a',64),'observe','unknown',CASE WHEN n IN(0,1) THEN $3::jsonb ELSE '[]'::jsonb END,clock_timestamp()+interval '1 day'
 FROM generate_series(0,767)n`, p.org, recent, payload); err != nil {
		t.Fatal(err)
	}
	oldID := historicalTestID(1301)
	if _, err = p.admin.Exec(ctx, historicalDLPFixtureInsert, p.org, oldID, older, payload); err != nil {
		t.Fatal(err)
	}
	const zero = "00000000-0000-0000-0000-000000000000"
	for _, profile := range []struct {
		limit int
		rows  []int
	}{{2, []int{0, 0, 2, 0}}, {1, []int{0, 0, 1, 1}}} {
		cursor := ""
		var found []string
		for i, want := range profile.rows {
			path := fmt.Sprintf("/api/dlp/decisions?limit=%d&rule_id=rule-a&mode=active", profile.limit)
			if cursor != "" {
				path += "&before=" + url.QueryEscape(cursor)
			}
			response := p.as("owner", "GET", path, nil)
			requireHTTP(t, response, 200)
			var page struct {
				Items []DLPDecisionView
				Next  string `json:"next_cursor"`
			}
			if err = json.Unmarshal(response.Body.Bytes(), &page); err != nil || len(page.Items) != want || (page.Next != "") != (i+1 < len(profile.rows)) || (page.Next != "" && page.Next == cursor) {
				t.Fatal("bounded DLP page lost continuation", profile.limit, i, len(page.Items), page.Next != "", err)
			}
			for _, item := range page.Items {
				found = append(found, item.ID)
			}
			cursor = page.Next
		}
		if len(found) != 2 || found[0] != historicalTestID(1) || found[1] != zero {
			t.Fatal("bounded DLP skipped or duplicated a decision", profile.limit, found)
		}
	}
	q := historicalQuery{Version: 1, Family: "dlp", From: older, Until: older.Add(24 * time.Hour), Filters: historicalQueryFilters{DLP: &historicalDLPFilters{RuleID: "rule-a", Mode: "active"}}}
	wire, _ := json.Marshal(q)
	accepted := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(1302), nil)
	requireHTTP(t, accepted, 202)
	id := historicalHTTPID(t, accepted)
	store, err := openHistoricalJobStorage(ctx, p.admin, nil)
	if err != nil {
		t.Fatal(err)
	}
	job, err := store.claimForExecution(ctx, p.org, historicalTestID(1303), historicalFamilies{dlp: true})
	if err != nil {
		t.Fatal(err)
	}
	if work, err := store.advanceHistoricalDLP(ctx, job, p.a.config.RuntimeRole, p.a.historicalKeys); err != nil || !work.Complete || work.Matched != 1 {
		t.Fatal("interactive guard removed retained history", work, err)
	}
	response := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil)
	requireHTTP(t, response, 200)
	var result struct{ Items []DLPDecisionView }
	if err = json.Unmarshal(response.Body.Bytes(), &result); err != nil || len(result.Items) != 1 || result.Items[0].ID != oldID {
		t.Fatal("older decision was unavailable through the authorized historical route", err)
	}
	if _, err = p.admin.Exec(ctx, `DROP INDEX public.dlp_decisions_history_order`); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, p.as("owner", "GET", "/api/dlp/decisions", nil), 503)
}

func TestDLPInteractiveBoundedNativePlansCapBeforeSparsePredicates(t *testing.T) {
	p, _, q := historicalDLPFixture(t)
	ctx := context.Background()
	historicalDLPFixtureSeed(t, p, q.From, 12000)
	if _, err := p.admin.Exec(ctx, `ANALYZE public.dlp_decisions`); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, deep := range []bool{false, true} {
			func() {
				frame := historicalRuntimeTx(t, p.observabilityFixture, true)
				defer rollbackReadmodelWork(frame)
				if err := boundDLPJournalPlan(ctx, frame); err != nil {
					t.Fatal(err)
				}
				if _, err := frame.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
					t.Fatal(err)
				}
				name := fmt.Sprintf("dlp_interactive_%s_%t", mode, deep)
				seek, types, parameters := "", "uuid,timestamptz,timestamptz,integer", "$1,$2,$3,$4"
				args := []any{p.org, q.Until.Add(-31 * 24 * time.Hour), q.Until, 51}
				orgArg := 1
				if deep {
					orgArg = 3
					seek = `AND (occurred_at,id)<($1,$2::uuid)`
					types = "timestamptz,uuid," + types
					parameters = "$1,$2,$3,$4,$5,$6"
					args = append([]any{q.From, "00000000-0000-0000-0000-000000001770"}, args...)
				}
				statement := `PREPARE ` + name + `(` + types + `) AS ` + boundedDLPJournalSQL(q.From, orgArg, `expires_at>clock_timestamp() AND channel='native'`, seek, dlpJournalPhysicalCandidates)
				if _, err := frame.Exec(ctx, statement); err != nil {
					t.Fatal(err)
				}
				defer frame.Exec(ctx, `DEALLOCATE `+name)
				var wire []byte
				if err := frame.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE `+name+`(`+parameters+`)`, append([]any{pgx.QueryExecModeSimpleProtocol}, args...)...).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var plans []struct{ Plan map[string]any }
				if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
					t.Fatal("invalid bounded DLP plan", err)
				}
				days := map[string]bool{}
				scanned := 0.0
				var walk func(map[string]any)
				walk = func(node map[string]any) {
					relation, _ := node["Relation Name"].(string)
					loops, _ := node["Actual Loops"].(float64)
					rows, _ := node["Actual Rows"].(float64)
					filtered, _ := node["Rows Removed by Filter"].(float64)
					if loops > 0 && strings.HasPrefix(relation, "dlp_decisions_") {
						days[relation] = true
						scanned += (rows + filtered) * loops
					}
					for _, child := range historicalPlanChildren(node) {
						walk(child)
					}
				}
				walk(plans[0].Plan)
				if scanned != dlpJournalPhysicalCandidates || len(days) != 1 || plans[0].Plan["Actual Rows"] != float64(1) {
					t.Fatal("sparse DLP filter scanned beyond the physical cap or lost boundary", scanned, days)
				}
				var generic, custom int64
				if err := frame.QueryRow(ctx, `SELECT generic_plans,custom_plans FROM pg_prepared_statements WHERE name=$1`, name).Scan(&generic, &custom); err != nil ||
					(mode == "force_generic_plan" && generic == 0) || (mode == "force_custom_plan" && custom == 0) {
					t.Fatal("requested bounded journal plan not used", generic, custom, err)
				}
				t.Logf("dlp_interactive_native_probe mode=%s deep=%t physical_source_rows=12000 source_scanned=%d active_leaves=%d warm_fixture=true sla_qualification=false", mode, deep, dlpJournalPhysicalCandidates, len(days))
			}()
		}
	}
}
