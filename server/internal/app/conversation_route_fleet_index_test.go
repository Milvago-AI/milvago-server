package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"
)

// Compare clean and dirty reads of the same groups. Unrelated, already published
// facts share the dirty hour so a time-first index cannot hide behind day pruning.
// This is an access-cost regression, not a capacity or latency qualification.
func TestConversationRoutingDirtyCorrectionsDoNotRescanFleetIndex(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_REAL_PROJECTOR") != "1" {
		t.Skip("requires the isolated shipped-worker fixture")
	}
	f, _, hot := privacyFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if err := initializeProductionReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	const selected, unrelated = 64, 32768
	ids := make([]string, selected)
	for n := range ids {
		ids[n] = fmt.Sprintf("d4990000-0000-4000-8000-%012d", n+1)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.devices
 (organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1::uuid,id,sha256(convert_to($1::uuid::text||id::text,'UTF8')),
 'Synthetic fleet-index fixture','test','0.7.0','approved' FROM unnest($2::uuid[]) d(id)`, f.org, ids); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Hour).Add(-2*time.Hour + 15*time.Minute)
	prepareFixtureFactDay(t, f.admin, at)
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,conversation_id)
 SELECT $1::uuid,$2::uuid,gen_random_uuid(),$3::timestamptz+n*interval '1 microsecond',
 'prompt','chatgpt.com','chrome','browser','observed',1,23,'unknown','synthetic-fleet-index'
 FROM generate_series(1,$4::integer) n`, f.org, hot, at, unrelated); err != nil {
		t.Fatal(err)
	}
	insertSelected := func(kind string, when time.Time) {
		t.Helper()
		if _, err := f.admin.Exec(ctx, `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,conversation_id)
 SELECT $1::uuid,id,gen_random_uuid(),$3::timestamptz,$4::text,
 'chatgpt.com','chrome','browser','observed',1,23,'unknown','synthetic-fleet-index'
 FROM unnest($2::uuid[]) d(id)`, f.org, ids, when, kind); err != nil {
			t.Fatal(err)
		}
	}
	insertSelected("prompt", at)
	worker := startProductionProjectors(t, f)
	awaitProductionConversationPublication(t, ctx, f)
	worker.cancel()
	worker.done.Wait()
	// A canceled observer can replace the fixture's single admin connection.
	// Restore its original tenant context before further fixture writes.
	if _, err := f.admin.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, f.org); err != nil {
		t.Fatal(err)
	}
	measure := func(wantLast time.Time) int64 {
		t.Helper()
		tx, err := tenantTx(ctx, f.a.db, f.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if err = pinConversationGlobalSource(ctx, tx, f.org); err != nil {
			t.Fatal(err)
		}
		var ready bool
		var groups, messages int
		var latest time.Time
		if err = tx.QueryRow(ctx, `SELECT bool_and(ready),count(*) FILTER(WHERE device_id IS NOT NULL)::integer,
 count(*) FILTER(WHERE device_id IS NOT NULL AND has_messages)::integer,max(last_at)
 FROM public.milvago_conversation_route_groups($1,$2,$3,'browser'::text,true)`, f.org, at.Add(-time.Minute), at.Add(time.Minute)).Scan(&ready, &groups, &messages, &latest); err != nil || !ready || groups != selected+1 || messages != groups || !latest.Equal(wantLast) {
			t.Fatal("fleet correction lost exact groups, messages or chronology", ready, groups, messages, latest, wantLast, err)
		}
		var raw []byte
		if err = tx.QueryRow(ctx, `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON, TIMING OFF)
 SELECT count(*) FROM public.milvago_conversation_route_groups($1,$2,$3,'browser'::text,true)`, f.org, at.Add(-time.Minute), at.Add(time.Minute)).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var plans []struct {
			Plan struct {
				Hits  int64 `json:"Shared Hit Blocks"`
				Reads int64 `json:"Shared Read Blocks"`
			}
		}
		if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 || plans[0].Plan.Hits+plans[0].Plan.Reads == 0 {
			t.Fatal("missing actual buffer accounting", err)
		}
		return plans[0].Plan.Hits + plans[0].Plan.Reads
	}
	clean := measure(at.Add(unrelated * time.Microsecond))
	insertSelected("response", at.Add(time.Second))
	var dirty int
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work
 WHERE organization_id=$1 AND family='shadow' AND device_scoped AND (dirty_models&2)=2`, f.org).Scan(&dirty); err != nil || dirty != selected {
		t.Fatal("fixture did not isolate dirty selected devices", dirty, err)
	}
	corrected := measure(at.Add(time.Second))
	var total int
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM public.shadow_events WHERE organization_id=$1`, f.org).Scan(&total); err != nil || total != unrelated+2*selected {
		t.Fatal("independent source-count control failed", total, err)
	}
	t.Logf("route_fleet_index clean_blocks=%d corrected_blocks=%d dirty_devices=%d source_facts=%d", clean, corrected, dirty, total)
	if corrected-clean > 4096 {
		// Keep the original failure fatal. The statistics control diagnoses whether
		// a missing access path or an empty-partition estimate caused the rescan.
		var indexes []byte
		if err := f.admin.QueryRow(ctx, `SELECT coalesce(jsonb_agg(jsonb_build_object(
 'index',indexrelid::regclass::text,'valid',indisvalid,'definition',pg_get_indexdef(indexrelid))),'[]'::jsonb)
 FROM pg_index WHERE indrelid IN(SELECT tableoid FROM public.shadow_events WHERE organization_id=$1 LIMIT 1)`, f.org).Scan(&indexes); err != nil {
			t.Fatal(err)
		}
		if len(indexes) > 32768 {
			t.Fatal("unexpected fixture index metadata size")
		}
		t.Logf("route_fleet_index_metadata=%s", indexes)
		if _, err := f.admin.Exec(ctx, `ANALYZE public.shadow_events`); err != nil {
			t.Fatal(err)
		}
		t.Logf("route_fleet_index_after_statistics corrected_blocks=%d original_extra_blocks=%d", measure(at.Add(time.Second)), corrected-clean)
		t.Fatal("small dirty correction rescanned the unrelated fleet index", corrected-clean)
	}
}
