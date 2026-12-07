package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestDiscoveryObservationCoverageDoesNotInventLegacyHistory(t *testing.T) {
	p := newDiscoveryObservationStorageFixture(t)
	ctx := context.Background()
	old := time.Now().UTC().Add(time.Minute).Truncate(time.Second)
	if _, err := p.admin.Exec(ctx, `DROP TABLE public.discovery_observation_coverage;
 INSERT INTO public.discovery_scans(organization_id,device_id,scope,sequence,pages,observed_at,complete) VALUES($1,$2,'legacy-coverage',1,1,$3,false)`, pgx.QueryExecModeSimpleProtocol, p.org, p.device, old); err != nil {
		t.Fatal(err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = initializeDiscoveryObservationStorage(ctx, tx, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var initial, again time.Time
	if err = p.admin.QueryRow(ctx, `SELECT covered_from FROM public.discovery_observation_coverage WHERE organization_id=$1`, p.org).Scan(&initial); err != nil || !initial.After(old.Add(time.Minute)) {
		t.Fatal("legacy scan was counted as a retained report", initial, old, err)
	}
	tx, err = p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = initializeDiscoveryObservationStorage(ctx, tx, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT covered_from FROM public.discovery_observation_coverage WHERE organization_id=$1`, p.org).Scan(&again); err != nil || !again.Equal(initial) {
		t.Fatal("restart changed the coverage boundary", again, initial, err)
	}
	var created string
	if err = p.admin.QueryRow(ctx, `INSERT INTO public.organizations(name,parent_id) VALUES('Synthetic coverage tenant',$1) RETURNING id::text`, p.org).Scan(&created); err != nil {
		t.Fatal(err)
	}
	var original string
	if err = p.admin.QueryRow(ctx, `SELECT current_setting('milvago.organization_id')`).Scan(&original); err != nil || original != p.org {
		t.Fatal("new tenant trigger changed its caller context", original, err)
	}
	// Read the new tenant only under its own RLS context.
	tx, err = tenantTx(ctx, p.admin, created)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.QueryRow(ctx, `SELECT public.discovery_observations_covered_from($1)`, created).Scan(&again); err != nil {
		t.Fatal("new tenant has no coverage", err)
	}
	tx.Rollback(ctx)
}

func TestDiscoveryObservationMetadataPagingKeepsStableReportsAndFrozenAdmission(t *testing.T) {
	p := newDiscoveryObservationStorageFixture(t)
	ctx := context.Background()
	// Both coverage probes must stay inside one UTC source day, even at midnight.
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-12 * time.Hour)
	if _, err := p.admin.Exec(ctx, `UPDATE public.discovery_observation_coverage SET covered_from=$2 WHERE organization_id=$1`, p.org, at.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	for sequence := int64(1); sequence <= 20; sequence++ {
		if !writeDiscoveryIdentityPage(t, p, at, sequence) {
			t.Fatal("missing stable report", sequence)
		}
	}
	writeDiscoveryIdentityPage(t, p, at, 22)
	if _, err := p.admin.Exec(ctx, `UPDATE public.discovery_observations SET private_ciphertext='',subject_id=NULL,private_until=statement_timestamp()-interval '1 second',expires_at=statement_timestamp()-interval '1 second' WHERE organization_id=$1 AND sequence=22`, p.org); err != nil {
		t.Fatal(err)
	}
	var snapshot string
	if err := p.admin.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	writeDiscoveryIdentityPage(t, p, at, 21)
	var cursor discoveryObservationCursor
	seen := map[int64]bool{}
	scanned := 0
	for n := 0; n < 3; n++ {
		tx, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		page, err := readDiscoveryObservationBatch(ctx, tx, p.org, at, at.Add(time.Second), snapshot, cursor)
		tx.Rollback(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if page.Scanned > 16 {
			t.Fatal("unbounded page")
		}
		scanned += page.Scanned
		for _, r := range page.Records {
			if seen[r.Report.Sequence] || r.Report.Sequence > 20 {
				t.Fatal("duplicate or late report", r.Report.Sequence)
			}
			seen[r.Report.Sequence] = true
			for _, e := range r.Report.Entities {
				if e.Display != nil {
					t.Fatal("private label entered metadata worker")
				}
			}
		}
		cursor = page.Next
		if page.Done {
			break
		}
	}
	if len(seen) != 20 || scanned != 22 {
		t.Fatal("stable observations, expiration or snapshot lost", len(seen), scanned)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = readDiscoveryObservationBatch(ctx, tx, p.org, at, at.Add(time.Second), snapshot, discoveryObservationCursor{}); err == nil {
		t.Fatal("runtime entered private metadata source")
	}
	tx.Rollback(ctx)
	tx, err = tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = readDiscoveryObservationBatch(ctx, tx, p.org, at.Add(-2*time.Hour), at, snapshot, discoveryObservationCursor{})
	tx.Rollback(ctx)
	if !errors.Is(err, errDiscoveryObservationCoverage) {
		t.Fatal("incomplete period was advertised as complete", err)
	}
}

func TestDiscoveryObservationMetadataCannotReturnAfterRetentionIncrease(t *testing.T) {
	p := newDiscoveryObservationStorageFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	if _, err := p.admin.Exec(ctx, `UPDATE public.discovery_observation_coverage SET covered_from=$2 WHERE organization_id=$1`, p.org, at.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !writeDiscoveryIdentityPage(t, p, at, 1) {
		t.Fatal("missing historical fixture")
	}
	var snapshot string
	if err := p.admin.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	read := func() discoveryObservationPage {
		t.Helper()
		tx, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		page, err := readDiscoveryObservationBatch(ctx, tx, p.org, at, at.Add(time.Second), snapshot, discoveryObservationCursor{})
		if err != nil {
			t.Fatal(err)
		}
		return page
	}
	if page := read(); len(page.Records) != 1 {
		t.Fatal("old record unavailable before policy change", page)
	}
	for _, days := range []int{1, 90} {
		if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=$2 WHERE organization_id=$1`, p.org, days); err != nil {
			t.Fatal(err)
		}
		if page := read(); len(page.Records) != 0 || !page.Done {
			t.Fatal("retention increase revived old metadata", days, page)
		}
	}
	var physical int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.discovery_observations WHERE organization_id=$1`, p.org).Scan(&physical); err != nil || physical != 1 {
		t.Fatal("fixture was physically purged instead of authorization checked", physical, err)
	}
}

func TestDiscoveryObservationReadPlansBoundSourceAndReceiptWork(t *testing.T) {
	p := newDiscoveryObservationStorageFixture(t)
	ctx := context.Background()
	day := historicalUTCDay(time.Now().UTC())
	at := day.Add(time.Hour)
	if _, err := p.admin.Exec(ctx, `WITH receipts AS (
 INSERT INTO public.discovery_observation_receipts(organization_id,device_id,scope,sequence,page,pages,id,occurred_at,fingerprint,admitted_xid,expires_at)
 SELECT $1,$2,'synthetic-plan',n,0,1,lpad(to_hex(n),32,'0')::uuid,$3,decode(repeat('00',32),'hex'),pg_current_xact_id(),$3::timestamptz+interval '1096 days'
 FROM generate_series(1,2000)n RETURNING *)
 INSERT INTO public.discovery_observations(organization_id,device_id,id,scope,sequence,page,pages,occurred_at,admitted_xid,metadata,private_ciphertext,private_until,expires_at)
 SELECT organization_id,device_id,id,scope,sequence,page,pages,occurred_at,admitted_xid,'{}','',$3::timestamptz+interval '1 hour',$3::timestamptz+interval '90 days' FROM receipts`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `ANALYZE public.discovery_observations; ANALYZE public.discovery_observation_receipts`); err != nil {
		t.Fatal(err)
	}
	var snapshot string
	if err := p.admin.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, deep := range []bool{false, true} {
			func() {
				tx, err := tenantTx(ctx, p.admin, p.org)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(ctx)
				if _, err = tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
					t.Fatal(err)
				}
				name := fmt.Sprintf("discovery_read_%s_%t", mode, deep)
				if _, err = tx.Exec(ctx, `PREPARE `+name+`(uuid,timestamptz,timestamptz,pg_snapshot,boolean,timestamptz,uuid,uuid) AS `+discoveryObservationReadSQL(day, deep)); err != nil {
					t.Fatal(err)
				}
				defer tx.Exec(ctx, `DEALLOCATE `+name)
				id := "00000000-0000-0000-0000-000000000000"
				if deep {
					id = fmt.Sprintf("%032x", 1000)
				}
				var raw []byte
				if err = tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE `+name+`($1,$2,$3,$4,$5,$6,$7,$8)`, pgx.QueryExecModeSimpleProtocol, p.org, day, day.Add(24*time.Hour), snapshot, deep, at, id, p.device).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				var plans []struct{ Plan map[string]any }
				if err = json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
					t.Fatal("invalid plan", err)
				}
				source, receipts := 0.0, 0.0
				indexed := false
				days := map[string]bool{}
				var walk func(map[string]any)
				walk = func(node map[string]any) {
					relation, _ := node["Relation Name"].(string)
					loops, _ := node["Actual Loops"].(float64)
					rows, _ := node["Actual Rows"].(float64)
					filtered, _ := node["Rows Removed by Filter"].(float64)
					if loops > 0 && strings.HasPrefix(relation, "discovery_observations_d") {
						days[relation] = true
						source += (rows + filtered) * loops
						index, _ := node["Index Name"].(string)
						indexed = index != "" || indexed
					}
					if loops > 0 && strings.HasPrefix(relation, "discovery_observation_receipts_h") {
						receipts += (rows + filtered) * loops
					}
					children, _ := node["Plans"].([]any)
					for _, child := range children {
						walk(child.(map[string]any))
					}
				}
				walk(plans[0].Plan)
				if source != 16 || receipts > 16 || receipts < 1 || !indexed || len(days) != 1 || !days["discovery_observations_d"+day.Format("20060102")] {
					t.Fatal("unbounded source or receipt work", mode, deep, source, receipts, indexed, days)
				}
			}()
		}
	}
}
