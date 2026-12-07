package app

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

// A small dirty-hour correction must not reread each device's retained history.
// SQL-seeded dummy facts measure source visits, not fleet capacity or throughput.
func TestConversationRoutingDirtySourceBoundsEachHour(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_REAL_PROJECTOR") != "1" {
		t.Skip("requires the isolated shipped-worker fixture")
	}
	f, _, device := privacyFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := initializeProductionReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	const devices, history = 17, 512
	ids := []string{device}
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.devices
 (organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1::uuid,('d4880000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,
 sha256(convert_to($1::uuid::text||'synthetic-dirty-hour-'||n,'UTF8')),
 'Synthetic dirty-hour fixture','test','0.7.0','approved' FROM generate_series(1,16) n`, f.org); err != nil {
		t.Fatal(err)
	}
	for n := 1; n < devices; n++ {
		ids = append(ids, fmt.Sprintf("d4880000-0000-4000-8000-%012d", n))
	}
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour + 15*time.Minute)
	old := at.Add(-24 * time.Hour)
	prepareFixtureFactDay(t, f.admin, old)
	prepareFixtureFactDay(t, f.admin, at)
	for _, id := range ids {
		if _, err := f.admin.Exec(ctx, `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,conversation_id)
 SELECT $1::uuid,$2::uuid,gen_random_uuid(),$3::timestamptz+n*interval '1 microsecond',
 'prompt','chatgpt.com','chrome','browser','observed',1,23,'unknown','synthetic-dirty-source'
 FROM generate_series(1,$4::integer) n`, f.org, id, old, history); err != nil {
			t.Fatal(err)
		}
	}
	worker := startProductionProjectors(t, f)
	awaitProductionConversationPublication(t, ctx, f)
	worker.cancel()
	worker.done.Wait()
	// A canceled observer can replace the fixture's single admin connection.
	// Restore its original tenant context before further fixture writes.
	if _, err := f.admin.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, f.org); err != nil {
		t.Fatal(err)
	}
	// The old hours are clean. Only one new hour per device needs correction.
	for _, id := range ids {
		if _, err := f.admin.Exec(ctx, `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,conversation_id)
 VALUES($1,$2,gen_random_uuid(),$3,'response','chatgpt.com','chrome','browser','observed',1,23,'unknown','synthetic-dirty-source')`, f.org, id, at); err != nil {
			t.Fatal(err)
		}
	}
	var dirty int
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work
 WHERE organization_id=$1 AND family='shadow' AND device_scoped AND (dirty_models&2)=2`, f.org).Scan(&dirty); err != nil || dirty != devices {
		t.Fatal("fixture did not isolate its recent dirty hours", dirty, err)
	}
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SET LOCAL enable_indexonlyscan=off`); err != nil {
		t.Fatal(err)
	}
	if err = pinConversationGlobalSource(ctx, tx, f.org); err != nil {
		t.Fatal(err)
	}
	reads := func() int64 {
		var count int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint
 FROM pg_stat_xact_user_tables WHERE relid IN(SELECT relid FROM pg_partition_tree('public.shadow_events'))`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	before := reads()
	var ready bool
	var groups, messages int
	var latest time.Time
	if err = tx.QueryRow(ctx, `SELECT bool_and(ready),count(*) FILTER(WHERE device_id IS NOT NULL)::integer,
 count(*) FILTER(WHERE device_id IS NOT NULL AND has_messages)::integer,max(last_at)
 FROM public.milvago_conversation_route_groups($1,$2,$3,'browser'::text,true)`, f.org, at.Add(-time.Minute), at.Add(time.Minute)).Scan(&ready, &groups, &messages, &latest); err != nil || !ready || groups != devices || messages != devices || !latest.Equal(at) {
		t.Fatal("dirty-hour correction changed retained groups or recent source visibility", ready, groups, messages, latest, err)
	}
	actual := reads() - before
	rollbackReadmodelWork(tx)
	tx, err = tenantTx(ctx, f.admin, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SET LOCAL enable_indexonlyscan=off`); err != nil {
		t.Fatal(err)
	}
	before = reads()
	var control int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.shadow_events WHERE organization_id=$1`, f.org).Scan(&control); err != nil {
		t.Fatal(err)
	}
	controlReads := reads() - before
	t.Logf("route_dirty_source_reads=%d dirty_hours=%d control_count=%d control_reads=%d", actual, dirty, control, controlReads)
	if control != devices*(history+1) || controlReads < int64(control) || actual == 0 {
		t.Fatal("source-read oracle missed its independent history control", actual, control, controlReads)
	}
	if actual > int64(3*devices+64) {
		t.Fatal("dirty-hour correction reread unrelated retained source hours", actual)
	}
}
