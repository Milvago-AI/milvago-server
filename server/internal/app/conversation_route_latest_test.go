package app

import (
	"context"
	"os"
	"testing"
	"time"
)

// Synthetic private summaries isolate routing work; they do not qualify fleet capacity.
func TestConversationRoutingReusesLatestMessageFlag(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_REAL_PROJECTOR") != "1" {
		t.Skip("requires the isolated shipped-worker fixture")
	}
	f, subject, device := privacyFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := initializeProductionReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-3 * time.Hour).Truncate(time.Microsecond)
	addThreadEvent(t, f, subject, device, threadEvent{at, "prompt", "synthetic-latest-route", "", "observed", ""})
	worker := startProductionProjectors(t, f)
	awaitProductionConversationPublication(t, ctx, f)
	worker.cancel()
	worker.done.Wait()
	// Stopping the worker can replace the fixture's pooled admin connection.
	seedTx, err := tenantTx(ctx, f.admin, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(seedTx)
	const selected = 1024
	for _, seed := range []struct {
		count int
		at    time.Time
		key   string
	}{
		{selected, at, "synthetic-selected-"},
		{8192, at.Add(-10 * 24 * time.Hour), "synthetic-unrelated-"},
	} {
		if _, err := seedTx.Exec(ctx, `INSERT INTO public.readmodel_conversation_routes
 (organization_id,device_id,bucket_start,source,tool,provider,conversation_id,first_at,last_at,has_messages)
 SELECT $1,$2,date_trunc('hour',$3::timestamptz,'UTC'),'browser','fixture','synthetic.example.invalid',
 $4||n::text,$3,$3,true FROM generate_series(1,$5::integer) n`, f.org, device, seed.at, seed.key, seed.count); err != nil {
			t.Fatal(err)
		}
	}
	// The latest clean hour can contain only navigation while an older hour has messages.
	if _, err := seedTx.Exec(ctx, `INSERT INTO public.readmodel_conversation_routes
 (organization_id,device_id,bucket_start,source,tool,provider,conversation_id,first_at,last_at,has_messages)
 SELECT $1,$2,date_trunc('hour',v.at,'UTC'),'browser','fixture','synthetic.example.invalid',
 v.key,v.at,v.at,v.messages
 FROM (VALUES('synthetic-older-message',$3::timestamptz,false),
 ('synthetic-older-message',$3::timestamptz-interval '48 hours',true),
 ('synthetic-no-message',$3::timestamptz,false),
 ('synthetic-no-message',$3::timestamptz-interval '48 hours',false)) v(key,at,messages)`, f.org, device, at); err != nil {
		t.Fatal(err)
	}
	// Retained chronology can advance beyond the explicitly requested period.
	latest := at.Add(2 * time.Hour)
	if _, err := seedTx.Exec(ctx, `INSERT INTO public.readmodel_conversation_routes
 (organization_id,device_id,bucket_start,source,tool,provider,conversation_id,first_at,last_at,has_messages)
 VALUES($1,$2,date_trunc('hour',$3::timestamptz,'UTC'),'browser','fixture','synthetic.example.invalid',
 'synthetic-selected-1',$3,$3,false)`, f.org, device, latest); err != nil {
		t.Fatal(err)
	}
	if err := seedTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SET LOCAL enable_indexonlyscan=off`); err != nil {
		t.Fatal(err)
	}
	reads := func() int64 {
		var n int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_stat_xact_user_tables
 WHERE relid IN(SELECT relid FROM pg_partition_tree('public.readmodel_conversation_routes'))`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err = pinConversationGlobalSource(ctx, tx, f.org); err != nil {
		t.Fatal(err)
	}
	before := reads()
	var ready bool
	var groups, messages, dated int
	var last time.Time
	if err = tx.QueryRow(ctx, `SELECT bool_and(ready),count(*) FILTER(WHERE device_id IS NOT NULL)::integer,
	count(*) FILTER(WHERE device_id IS NOT NULL AND has_messages)::integer,
	count(*) FILTER(WHERE device_id IS NOT NULL AND last_at IS NOT NULL)::integer,max(last_at)
 FROM public.milvago_conversation_route_groups($1,$2,$3,''::text,true)`, f.org, at.Add(-time.Minute), at.Add(time.Minute)).Scan(&ready, &groups, &messages, &dated, &last); err != nil || !ready || messages != selected+2 || groups != selected+3 || dated != groups || !last.Equal(latest) {
		t.Fatal("routing did not preserve retained chronology and older message eligibility", ready, groups, messages, dated, last, err)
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
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_conversation_routes WHERE organization_id=$1`, f.org).Scan(&control); err != nil {
		t.Fatal(err)
	}
	controlReads := reads() - before
	t.Logf("route_latest_model_reads=%d groups=%d control_count=%d control_reads=%d", actual, groups, control, controlReads)
	if control != selected+8192+6 || controlReads < int64(control) || actual == 0 {
		t.Fatal("routing model-read oracle missed its independent negative control", actual, control, controlReads)
	}
	if actual > int64(groups+64) {
		t.Fatal("routing reread headers already proven by its selected period", actual)
	}
}
