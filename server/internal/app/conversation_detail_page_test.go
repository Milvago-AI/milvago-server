package app

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestConversationDetailPageBoundsWideMetadataAndAvoidsUnneededGrouping(t *testing.T) {
	f, subject, device := privacyFixture(t)
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	var lastID string
	for n := range 24 {
		lastID = addThreadEvent(t, f, subject, device, threadEvent{base.Add(time.Duration(n) * time.Second), "prompt", "synthetic-detail-page", "synthetic-detail-correlation", "observed", ""})
	}
	trace, restore := traceDataReadFixture(t, f)
	defer restore()
	for _, key := range []string{"conv:synthetic-detail-page", "corr:synthetic-detail-correlation"} {
		path := "/api/shadow/conversation?device_id=" + device + "&key=" + url.QueryEscape(key) + "&limit=3"
		response := f.call("GET", path, nil, "")
		requireHTTP(t, response, 200)
		var page struct {
			Items []ThreadMessage `json:"items"`
			Older string          `json:"older_cursor"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || len(page.Items) != 3 || page.Older == "" {
			t.Fatal("detail cursor lost its bounded first page", err, len(page.Items))
		}
		if !page.Items[0].OccurredAt.Equal(base.Add(21*time.Second)) || !page.Items[2].OccurredAt.Equal(base.Add(23*time.Second)) {
			t.Fatal("detail page changed chronological output")
		}
		trace.Lock()
		var selected *dataReadTraceEntry
		for _, entry := range trace.queries {
			if strings.Contains(entry.sql, "detail_page AS MATERIALIZED") {
				selected = entry
			}
		}
		trace.Unlock()
		if selected == nil {
			t.Fatal("detail read did not select its page before metadata")
		}
		if strings.HasPrefix(key, "corr:") && strings.Contains(selected.sql, "conversation_events AS") {
			t.Fatal("a direct correlation lookup rebuilt unrelated chronology")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		tx, err := tenantTx(ctx, f.a.db, f.org)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SET LOCAL jit=off`); err != nil {
			rollbackReadmodelWork(tx)
			cancel()
			t.Fatal(err)
		}
		var raw json.RawMessage
		err = tx.QueryRow(ctx, `EXPLAIN (ANALYZE,FORMAT JSON) `+selected.sql, selected.args...).Scan(&raw)
		rollbackReadmodelWork(tx)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		var plans []struct{ Plan map[string]any }
		if err = json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
			t.Fatal("missing detail plan", err)
		}
		rows := map[string]float64{}
		var visit func(map[string]any)
		visit = func(node map[string]any) {
			if name, ok := node["Subplan Name"].(string); ok && (name == "CTE detail_page" || name == "CTE detail_metadata") {
				rows[name], _ = node["Actual Rows"].(float64)
			}
			if children, ok := node["Plans"].([]any); ok {
				for _, child := range children {
					visit(child.(map[string]any))
				}
			}
		}
		visit(plans[0].Plan)
		if rows["CTE detail_page"] != 4 || rows["CTE detail_metadata"] != 4 {
			t.Fatal("detail enriched records outside the cursor page", rows)
		}
		response = f.call("GET", path+"&cursor="+url.QueryEscape(page.Older), nil, "")
		requireHTTP(t, response, 200)
		if err = json.Unmarshal(response.Body.Bytes(), &page); err != nil || len(page.Items) != 3 || !page.Items[2].OccurredAt.Equal(base.Add(20*time.Second)) {
			t.Fatal("detail cursor repeated or dropped records", err)
		}
	}
	response := f.call("GET", "/api/shadow/conversation?device_id="+device+"&key=event:"+lastID, nil, "")
	requireHTTP(t, response, 200)
	var eventPage struct {
		Items []ThreadMessage `json:"items"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &eventPage); err != nil || len(eventPage.Items) != 1 || eventPage.Items[0].ID != lastID {
		t.Fatal("direct event detail changed identity", err)
	}
	trace.Lock()
	defer trace.Unlock()
	var eventQuery *dataReadTraceEntry
	for _, entry := range trace.queries {
		if strings.Contains(entry.sql, "detail_page AS MATERIALIZED") {
			eventQuery = entry
		}
	}
	if eventQuery == nil || strings.Contains(eventQuery.sql, "conversation_events AS") {
		t.Fatal("a direct event lookup rebuilt unrelated chronology")
	}
}
