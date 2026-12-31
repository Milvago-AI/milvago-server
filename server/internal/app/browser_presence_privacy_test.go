package app

import (
	"encoding/json"
	"testing"
)

// A discovery-only visit cannot acquire request details, even via a late
// completion in the same batch as a fully observed conversation.
func TestDiscoveryVisitsExcludeRequestDetails(t *testing.T) {
	x := newIngestBatchFixture(t)
	size := int64(1234)
	for index, tc := range []struct{ tool, provider, detector string }{
		{"safari", "mammouth.ai", "presence"},
		{"firefox", "mammouth.ai", "presence"},
		{"chrome", "mammouth.ai", "presence"},
		{"chrome", "mammouth.ai", "dom"},
		{"safari", "chatgpt.com", "presence"},
	} {
		t.Run(tc.tool+"/"+tc.provider+"/"+tc.detector, func(t *testing.T) {
			visit, prompt := x.events[2*index], x.events[2*index+1]
			visit.Tool, visit.Provider, visit.Detector = tc.tool, tc.provider, tc.detector
			visit.Kind, visit.Prompt, visit.Characters = "navigation", nil, 0
			visit.ConversationID = "synthetic-visit"
			visit.InputTokens, visit.OutputTokens, visit.BodyBytes = &size, &size, &size
			prompt.Tool, prompt.Detector = tc.tool, "dom"
			x.call(t, []V2Event{visit, prompt}, 200)
			check := func() {
				t.Helper()
				var minimal bool
				err := x.f.admin.QueryRow(t.Context(), `SELECT model='' AND effort='' AND conversation_id='' AND session=''
 AND body_bytes IS NULL AND input_tokens IS NULL AND output_tokens IS NULL
 FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3
 AND provider=$4 AND tool=$5 AND kind='navigation' AND detector='presence'`,
					x.f.org, x.device, visit.ID, visit.Provider, tc.tool).Scan(&minimal)
				if err != nil || !minimal {
					t.Errorf("expected a visit without request details: %v", err)
				}
			}
			check()
			completions := []V2Completion{
				{ID: visit.ID, ConversationID: "synthetic-visit", Model: "example", Effort: "high", Session: "signed_in", BodyBytes: &size},
				{ID: prompt.ID, Model: "example"},
			}
			w := x.f.callAs("POST", "/v2/events/complete", map[string]any{"completions": completions}, nil, "", x.credential)
			requireHTTP(t, w, 200)
			var result struct {
				Applied []string `json:"applied_ids"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || len(result.Applied) != 1 || result.Applied[0] != prompt.ID {
				t.Error("only the prompt should be completed")
			}
			check()
			var model string
			query := "SELECT model FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3"
			if err := x.f.admin.QueryRow(t.Context(), query, x.f.org, x.device, prompt.ID).Scan(&model); err != nil || model != "example" {
				t.Errorf("missing authorized completion: %v", err)
			}
		})
	}
}
