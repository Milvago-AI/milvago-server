package app

import (
	"context"
	"os"
	"testing"
	"time"
)

// Empty summaries are valid after source deletion. Unrelated retained hours
// must not turn boundary correction or the unsafe check into a history scan.
func TestConversationRoutingBoundaryReadsAvoidUnrelatedHours(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_REAL_PROJECTOR") != "1" {
		t.Skip("requires the isolated shipped-worker fixture")
	}
	f, subject, device := privacyFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := initializeProductionReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	addThreadEvent(t, f, subject, device, threadEvent{at, "prompt", "synthetic-boundary-route", "", "observed", ""})
	worker := startProductionProjectors(t, f)
	awaitProductionConversationPublication(t, ctx, f)
	worker.cancel()
	worker.done.Wait()
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.devices
 (organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1::uuid,('d4840000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,
 sha256(convert_to($1::uuid::text||'synthetic-boundary-device-'||n,'UTF8')),
 'Synthetic boundary fixture','test','0.7.0','approved' FROM generate_series(1,128) n`, f.org); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.readmodel_conversation_route_hours
 (organization_id,device_id,bucket_start,first_at,last_at,unsafe)
 SELECT $1::uuid,('d4840000-0000-4000-8000-'||lpad(d::text,12,'0'))::uuid,
 $2::timestamptz+h*interval '1 hour',NULL,NULL,false FROM generate_series(1,128) d CROSS JOIN generate_series(0,63) h`,
		f.org, at.Truncate(time.Hour).Add(-10*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Run the real query through its runtime pool. The independent negative
	// control uses a separate fixture-owner transaction, without granting access.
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
 WHERE relid IN(SELECT relid FROM pg_partition_tree('public.readmodel_conversation_route_hours'))`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := reads()
	var runtimeRole string
	if err = tx.QueryRow(ctx, `SELECT current_user`).Scan(&runtimeRole); err != nil || runtimeRole != f.a.config.RuntimeRole {
		t.Fatal("boundary probe did not use the runtime principal", err)
	}
	if err = pinConversationGlobalSource(ctx, tx, f.org); err != nil {
		t.Fatal(err)
	}
	var ready bool
	var groups int
	if err = tx.QueryRow(ctx, `SELECT bool_and(ready),count(*) FILTER(WHERE device_id IS NOT NULL)::integer
 FROM public.milvago_conversation_route_groups($1,$2,$3,''::text,false)`, f.org, at.Add(-time.Minute), at.Add(time.Minute)).Scan(&ready, &groups); err != nil || !ready || groups != 1 {
		t.Fatal("boundary probe did not exercise the exact published routing branch", ready, groups, err)
	}
	after := reads()
	rollbackReadmodelWork(tx)
	if after-before == 0 {
		t.Fatal("runtime model-read counter did not observe its boundary lookup")
	}
	tx, err = tenantTx(ctx, f.admin, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SET LOCAL enable_indexonlyscan=off`); err != nil {
		t.Fatal(err)
	}
	controlBefore := reads()
	var control int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_conversation_route_hours WHERE organization_id=$1`, f.org).Scan(&control); err != nil {
		t.Fatal(err)
	}
	controlReads := reads() - controlBefore
	t.Logf("route_boundary_model_reads=%d groups=%d control_count=%d control_reads=%d synthetic_empty_summaries=8192 not_capacity_evidence=true", after-before, groups, control, controlReads)
	if control < 8192 || controlReads < 8192 {
		t.Fatal("boundary model-read oracle missed its full-history negative control")
	}
	if after-before > 64 {
		t.Fatal("boundary or unsafe lookup walked unrelated historical summaries", after-before)
	}
}
