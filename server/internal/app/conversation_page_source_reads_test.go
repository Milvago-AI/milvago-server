package app

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"
	"time"
)

// Count source heap visits, including covering-index reads, in the actual page
// query. The independent full-source read proves that the counter is effective.
func TestConversationCompactPageAvoidsRepeatedEventLookup(t *testing.T) {
	f, _, device := privacyFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	const events = 512
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,conversation_id)
 SELECT $1::uuid,$2::uuid,gen_random_uuid(),$3::timestamptz+n*interval '1 microsecond',
 'prompt','chatgpt.com','chrome','browser','observed',1,23,'unknown','synthetic-page-reuse'
 FROM generate_series(1,$4::integer) n`, f.org, device, at, events); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy)
 VALUES($1,repeat('e',64),'{}') ON CONFLICT DO NOTHING`, f.org); err != nil {
		t.Fatal(err)
	}
	// Evidence on both sides of the256-key boundary must count once each;
	// a physically retained expired decision at the last key must count zero.
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.dlp_decisions
 (organization_id,id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 SELECT $1::uuid,gen_random_uuid(),$3::timestamptz,'browser',repeat('e',64),$2::uuid,k.id,'observe','observed','[]',
 CASE WHEN k.n=512 THEN now()-interval '1 second' ELSE now()+interval '1 hour' END
 FROM (SELECT id,row_number() OVER(ORDER BY id) n FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2) k
 WHERE k.n IN(1,257,512)`, f.org, device, at); err != nil {
		t.Fatal(err)
	}
	trace, restore := traceProductionConversationsFixture(t, f)
	defer restore()
	q := url.Values{"from": {at.Add(-time.Minute).Format(time.RFC3339Nano)}, "to": {at.Add(time.Minute).Format(time.RFC3339Nano)}, "limit": {"1"}}
	items, total := readConversationPage(t, f, "?"+q.Encode())
	if total != 1 || len(items) != 1 || items[0].Prompts != events || items[0].DLPEvents != 2 {
		t.Fatal("source-read fixture did not return its exact conversation counters")
	}
	entry := trace.query("period")
	if entry == nil {
		t.Fatal("actual compact page query was not captured")
	}
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = pinConversationGlobalSource(ctx, tx, f.org); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SET LOCAL jit=off; SET LOCAL plan_cache_mode=force_custom_plan; SET LOCAL enable_indexonlyscan=off; SET LOCAL enable_sort=off`); err != nil {
		t.Fatal(err)
	}
	reads := func() int64 {
		var n int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint
 FROM pg_stat_xact_user_tables WHERE relid IN(SELECT relid FROM pg_partition_tree('public.shadow_events'))`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := reads()
	var plan json.RawMessage
	if err = tx.QueryRow(ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+entry.sql, entry.args...).Scan(&plan); err != nil {
		t.Fatal(err)
	}
	if len(plan) == 0 || len(plan) > 2*1024*1024 || !json.Valid(plan) {
		t.Fatal("invalid bounded page plan")
	}
	after := reads()
	var control int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2`, f.org, device).Scan(&control); err != nil {
		t.Fatal(err)
	}
	controlReads := reads() - after
	t.Logf("compact_page_source_reads=%d events=%d control_count=%d control_reads=%d index_only_disabled_for_oracle=true not_capacity_evidence=true", after-before, events, control, controlReads)
	if control != events || controlReads < events {
		t.Fatal("source-read oracle missed the independent negative control")
	}
	if after-before > 2*events+64 {
		t.Fatal("compact page fetched every event again after selecting its metadata", after-before)
	}
}
