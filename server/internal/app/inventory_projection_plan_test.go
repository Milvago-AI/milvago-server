package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestInventoryProjectionSparseReportsPlan(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	const device = "10000000-0000-0000-0000-000000000002"
	if _, err := f.admin.Exec(ctx, `INSERT INTO devices(organization_id,id,credential_hash,hostname,platform,version,status) VALUES($1,$2,decode(repeat('ac',32),'hex'),'Synthetic host','test','test','approved')`, f.org, device); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO detector_health(organization_id,device_id,id,payload)
 SELECT $1,$2,md5('sparse-projection-'||n)::uuid,jsonb_build_object('window_start',now()-interval '1 hour','window_end',now(),'padding',repeat(md5(n::text),32),'candidates',CASE WHEN n%100=0 THEN jsonb_build_array(jsonb_build_object('domain','fixture.example.invalid','count',1)) ELSE '[]'::jsonb END)
 FROM generate_series(1,20000)n`, f.org, device); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `VACUUM (ANALYZE) detector_candidate_observations`); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	query := `SELECT domain,device_id,sum(observations)::bigint FROM detector_candidate_observations WHERE organization_id=$1 AND received_at>now()-interval '30 days' GROUP BY domain,device_id`
	var planJSON []byte
	if err = tx.QueryRow(ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+query, f.org).Scan(&planJSON); err != nil {
		t.Fatal(err)
	}
	var plans []struct{ Plan readPlan }
	if err = json.Unmarshal(planJSON, &plans); err != nil {
		t.Fatal(err)
	}
	found := false
	var scanned float64
	var visit func(readPlan)
	visit = func(n readPlan) {
		if n.Relation == "detector_health" || strings.HasPrefix(n.Relation, "detector_health_") {
			t.Error("inventory reopened raw reports")
		}
		if n.Relation == "detector_candidate_observations" || strings.HasPrefix(n.Relation, "detector_candidate_observations_") {
			found = true
			scanned += n.Rows * n.Loops
		}
		for _, child := range n.Children {
			visit(child)
		}
	}
	if len(plans) != 1 {
		t.Fatal("missing explain plan")
	}
	visit(plans[0].Plan)
	if !found {
		t.Fatal("projection scan not measured")
	}
	if scanned > 200 {
		t.Errorf("read %.0f rows for 200 candidates across partitions", scanned)
	}
	var domain, gotDevice string
	var total int
	if err = tx.QueryRow(ctx, query, f.org).Scan(&domain, &gotDevice, &total); err != nil {
		t.Fatal(err)
	}
	if domain != "fixture.example.invalid" || gotDevice != device || total != 200 {
		t.Fatalf("incorrect projected result: %q/%q/%d", domain, gotDevice, total)
	}
	t.Logf("20000 retained reports -> 200 candidate rows; shared blocks=%d", plans[0].Plan.Hit+plans[0].Plan.Read)
}
