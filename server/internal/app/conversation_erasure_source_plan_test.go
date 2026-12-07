package app

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestConversationErasureSourceIndexBoundsIndependentDeviceAndSubjectPrefixes(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_ERASURE_SOURCE_PLAN") != "1" {
		t.Skip("requires the isolated physical erasure source-index fixture")
	}
	p, _ := newConversationErasureJobFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	at := day.Add(8 * time.Hour)
	prepareFixtureFactDay(t, p.admin, day)
	var otherDevice, otherSubject string
	if err := p.admin.QueryRow(ctx, `INSERT INTO public.devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'Synthetic unrelated erasure plan device','test','test','approved') RETURNING id::text`, p.org, hash(randomToken())).Scan(&otherDevice); err != nil {
		t.Fatal(err)
	}
	if err := p.admin.QueryRow(ctx, `INSERT INTO public.collaborators(organization_id,subject,display_name,email) VALUES($1,'synthetic-erasure-plan-unrelated','','') RETURNING id::text`, p.org).Scan(&otherSubject); err != nil {
		t.Fatal(err)
	}
	// One old index matches the device but not the subject; the other matches
	// the subject but not the device. Both unrelated prefixes must be skipped.
	for first := 1; first <= 121000; first += 1000 {
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector,collaborator_id)
 SELECT $1,CASE WHEN n BETWEEN 60001 AND 120000 THEN $3::uuid ELSE $2::uuid END,
 md5('synthetic-erasure-index-plan/'||n::text)::uuid,$6::timestamptz+(n%3600)*interval '1 second',
 'prompt','chatgpt.com','browser','chrome','observed',1,1,'unknown','conversation',
 CASE WHEN n<=60000 THEN $5::uuid ELSE $4::uuid END FROM generate_series($7::integer,$7::integer+999)n`, p.org, p.device, otherDevice, p.subject, otherSubject, at, first); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, `ANALYZE public.shadow_events`); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("MILVAGO_PRODUCTION_ERASURE_INDEX_CONTROL") == "1" {
		if _, err := p.admin.Exec(ctx, `DROP INDEX public.shadow_events_erasure`); err != nil {
			t.Fatal(err)
		}
	}
	read := beginConversationRawStateWork(t, p)
	defer rollbackReadmodelWork(read)
	if _, err := read.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL plan_cache_mode=force_custom_plan`); err != nil {
		t.Fatal(err)
	}
	args := []any{p.org, p.device, p.subject, day, day.Add(24 * time.Hour), 64}
	var keys []byte
	if err := read.QueryRow(ctx, conversationErasureKeysSQL, args...).Scan(&keys); err != nil {
		t.Fatal(err)
	}
	var got []struct {
		ID string    `json:"id"`
		At time.Time `json:"at"`
	}
	if err := json.Unmarshal(keys, &got); err != nil || len(got) != 64 {
		t.Fatal("actual source selection changed its key bound", len(got), err)
	}
	var correct bool
	if err := read.QueryRow(ctx, `SELECT count(*)=64 AND bool_and(e.device_id=$2 AND e.collaborator_id=$3 AND e.occurred_at>=$4 AND e.occurred_at<$5)
 FROM jsonb_to_recordset($6::jsonb) k(id uuid,at timestamptz) JOIN public.shadow_events e ON e.organization_id=$1 AND e.device_id=$2 AND e.collaborator_id=$3 AND e.id=k.id AND e.occurred_at=k.at`, p.org, p.device, p.subject, day, day.Add(24*time.Hour), keys).Scan(&correct); err != nil || !correct {
		t.Fatal("source keys crossed device/identity/day", correct, err)
	}
	var raw []byte
	if err := read.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) `+conversationErasureKeysSQL, args...).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var plans []struct {
		Plan struct {
			Rows  float64 `json:"Actual Rows"`
			Hits  int     `json:"Shared Hit Blocks"`
			Reads int     `json:"Shared Read Blocks"`
			Temps int     `json:"Temp Written Blocks"`
		} `json:"Plan"`
		Millis float64 `json:"Execution Time"`
	}
	if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
		t.Fatal("invalid erasure source plan", err)
	}
	plan := plans[0]
	if plan.Plan.Rows != 1 || plan.Plan.Hits+plan.Plan.Reads < 1 || plan.Plan.Hits+plan.Plan.Reads > 256 || plan.Plan.Temps != 0 {
		t.Fatal("source batch walked unrelated device or subject prefixes or spilled", plan)
	}
	var tree []map[string]any
	if err := json.Unmarshal(raw, &tree); err != nil {
		t.Fatal(err)
	}
	var names []string
	var visit func(map[string]any)
	visit = func(node map[string]any) {
		if name, ok := node["Index Name"].(string); ok {
			names = append(names, name)
		}
		if children, ok := node["Plans"].([]any); ok {
			for _, child := range children {
				if nested, ok := child.(map[string]any); ok {
					visit(nested)
				}
			}
		}
	}
	visit(tree[0]["Plan"].(map[string]any))
	var indexed bool
	if err := read.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_inherits h JOIN pg_class c ON c.oid=h.inhrelid WHERE h.inhparent=to_regclass('public.shadow_events_erasure') AND c.relname=ANY($1::text[]))`, names).Scan(&indexed); err != nil || !indexed {
		t.Fatal("actual key query did not use the prepared source index", indexed, err)
	}
	var erasureBytes, legacyBytes int64
	if err := read.QueryRow(ctx, `SELECT
 (SELECT coalesce(sum(pg_relation_size(h.inhrelid)),0)::bigint FROM pg_inherits h WHERE h.inhparent=to_regclass('public.shadow_events_erasure')),
 (SELECT coalesce(sum(pg_relation_size(h.inhrelid)),0)::bigint FROM pg_inherits h WHERE h.inhparent=to_regclass('public.shadow_events_collaborator_lookup'))`).Scan(&erasureBytes, &legacyBytes); err != nil || erasureBytes < 1 {
		t.Fatal("physical source index footprint was not measured", erasureBytes, legacyBytes, err)
	}
	t.Logf("physical_source_rows=121000 unrelated_device_rows=60000 unrelated_subject_rows=60000 selected_keys=64 query_ms=%.3f shared_buffers=%d temp_written=%d warm_fixture=true", plan.Millis, plan.Plan.Hits+plan.Plan.Reads, plan.Plan.Temps)
	t.Logf("synthetic_erasure_index_bytes=%d existing_collaborator_index_bytes=%d both_indexes_retained=true production_capacity_unqualified=true", erasureBytes, legacyBytes)
}
