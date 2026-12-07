package app

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestConversationPeriodPointLookupPrunesHistory(t *testing.T) {
	f, subject, device := privacyFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	old := at.AddDate(0, 0, -400)
	if err := prepareFactStorageDay(ctx, f.admin, "shadow_events", old); err != nil {
		t.Fatal(err)
	}
	addThreadEvent(t, f, subject, device, threadEvent{at, "prompt", "synthetic-period-pruning", "", "observed", ""})
	trace, restore := traceProductionConversationsFixture(t, f)
	defer restore()
	q := url.Values{"from": {at.Add(-time.Minute).Format(time.RFC3339Nano)}, "to": {at.Add(time.Minute).Format(time.RFC3339Nano)}, "limit": {"1"}}
	items, total := readConversationPage(t, f, "?"+q.Encode())
	if total != 1 || len(items) != 1 {
		t.Fatal("period fixture did not return its exact page", total, len(items))
	}
	entry := trace.query("period")
	if entry == nil {
		t.Fatal("period query was not captured")
	}
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = pinConversationGlobalSource(ctx, tx, f.org); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SET LOCAL jit=off; SET LOCAL plan_cache_mode=force_custom_plan; SET LOCAL enable_sort=off`); err != nil {
		t.Fatal(err)
	}
	var raw json.RawMessage
	if err = tx.QueryRow(ctx, `EXPLAIN (FORMAT JSON) `+entry.sql, entry.args...).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var plans []struct{ Plan map[string]any }
	if len(raw) > 4*1024*1024 || json.Unmarshal(raw, &plans) != nil || len(plans) != 1 {
		t.Fatal("invalid bounded period plan")
	}
	oldName := "shadow_events_d" + old.Format("20060102")
	point := regexp.MustCompile(`\b(?:k(?:_[0-9]+)?\.id|g(?:_[0-9]+)?\.latest)\b`)
	pointPlans, unrelated, historicalPlans := 0, 0, 0
	var visit func(map[string]any)
	visit = func(node map[string]any) {
		if node["Relation Name"] == oldName {
			historicalPlans++
		}
		condition, _ := node["Index Cond"].(string)
		filter, _ := node["Filter"].(string)
		if relation, ok := node["Relation Name"].(string); ok && strings.HasPrefix(relation, "shadow_events") && point.MatchString(condition+" "+filter) {
			pointPlans++
			if relation == oldName {
				unrelated++
			}
		}
		children, _ := node["Plans"].([]any)
		for _, child := range children {
			visit(child.(map[string]any))
		}
	}
	visit(plans[0].Plan)
	if pointPlans == 0 || unrelated != 0 || historicalPlans != 0 {
		t.Fatal("point metadata planning retained an unrelated historical partition", pointPlans, unrelated, historicalPlans)
	}
	t.Logf("period_point_planning metadata_scans=%d unrelated_history_plans=%d all_history_plans=%d", pointPlans, unrelated, historicalPlans)
}
