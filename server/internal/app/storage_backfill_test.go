package app

import (
	"context"
	"testing"
)

func TestStorageBackfillResumeAndReadiness(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	const device = "40000000-0000-0000-0000-000000000001"
	if _, err := f.admin.Exec(ctx, `INSERT INTO devices(organization_id,id,credential_hash,hostname,platform,version,status) VALUES($1,$2,decode(repeat('cd',32),'hex'),'Synthetic host','test','test','approved')`, f.org, device); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO detector_health(organization_id,device_id,id,payload) SELECT $1,$2,md5('checkpoint-'||n)::uuid,jsonb_build_object('window_start',now()-interval '1 hour','window_end',now(),'candidates',jsonb_build_array(jsonb_build_object('domain','fixture.example.invalid','count',n))) FROM generate_series(1,6)n`, f.org, device); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `DELETE FROM detector_candidate_observations; UPDATE storage_backfills SET completed=false,organization_id='00000000-0000-0000-0000-000000000000',device_id='00000000-0000-0000-0000-000000000000',report_id='00000000-0000-0000-0000-000000000000'`); err != nil {
		t.Fatal(err)
	}
	if pool, err := OpenRuntimeDatabase(ctx, f.a.config); err == nil {
		pool.Close()
		t.Fatal("runtime accepted incomplete backfill")
	}
	if done, err := inventoryProjectionBatch(ctx, f.admin, 1); err != nil || done {
		t.Fatalf("first checkpoint: done=%t err=%v", done, err)
	}
	var n int
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM detector_candidate_observations`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("checkpoint row count=%d err=%v", n, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := inventoryProjectionBatch(cancelled, f.admin, 1); err == nil {
		t.Fatal("cancelled migration succeeded")
	}
	if err := resumeStorageBackfills(ctx, f.admin); err != nil {
		t.Fatal(err)
	}
	var total int
	if err := f.admin.QueryRow(ctx, `SELECT count(*),sum(observations) FROM detector_candidate_observations`).Scan(&n, &total); err != nil || n != 6 || total != 21 {
		t.Fatalf("resumed projection=%d/%d err=%v", n, total, err)
	}
	pool, err := OpenRuntimeDatabase(ctx, f.a.config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var readable bool
	if err = pool.QueryRow(ctx, `SELECT has_table_privilege(current_user,'public.storage_backfills','SELECT')`).Scan(&readable); err != nil || readable {
		t.Fatalf("private checkpoint exposed: %t %v", readable, err)
	}
	for _, limit := range []int{0, -1, 501} {
		if _, err = inventoryProjectionBatch(ctx, f.admin, limit); err == nil {
			t.Fatalf("invalid batch size %d accepted", limit)
		}
	}
}
