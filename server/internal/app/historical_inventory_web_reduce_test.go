package app

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func historicalInventoryWebReductionFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery, historicalJob, *historicalKeyRing) {
	t.Helper()
	p, store, q := historicalInventoryWebFixture(t)
	ctx := context.Background()
	role, ring := p.a.config.RuntimeRole, historicalAuditWorkerRing(t)
	q.Filters.Providers = []string{"other.invalid", "synthetic.invalid"}
	if err := initializeHistoricalInventoryWebParts(ctx, p.admin, role); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1,('40000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,
 sha256(convert_to('inventory-reduction-'||n::text,'UTF8')),'','synthetic','0','approved'
 FROM generate_series(0,129)n`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,detector)
 SELECT $1,('40000000-0000-4000-8000-'||lpad((n%130)::text,12,'0'))::uuid,
 lpad(to_hex(n),32,'0')::uuid,$2::timestamptz+(CASE WHEN n=130 THEN 200 ELSE n END)*interval '1 microsecond',
 'navigation',CASE WHEN n=130 THEN 'other.invalid' ELSE 'synthetic.invalid' END,
 'synthetic','browser',CASE WHEN n%4=0 THEN 'blocked' ELSE 'observed' END,1,0,'unknown','presence'
 FROM generate_series(0,130)n`, p.org, q.From); err != nil {
		t.Fatal(err)
	}
	historicalAuditPrepare(t, p, q)
	job, err := store.claim(ctx, p.org, historicalTestID(1950))
	if err != nil {
		t.Fatal(err)
	}
	return p, store, q, job, ring
}

func TestHistoricalInventoryWebReductionCountsDistinctDevicesAcrossBatches(t *testing.T) {
	p, store, q, job, ring := historicalInventoryWebReductionFixture(t)
	ctx := context.Background()
	role := p.a.config.RuntimeRole
	var cursor historicalInventoryWebReductionCursor
	if work, err := store.advanceHistoricalInventoryWebScan(ctx, job, role, ring); err != nil || work.ScanComplete || work.Scanned != 128 {
		t.Fatal("fixture did not leave an unfinished source scan", work, err)
	}
	if work, err := store.previewHistoricalInventoryWebReduction(ctx, job, role, ring, cursor); err != errHistoricalArtifactEvidence || len(work.Totals) != 0 {
		t.Fatal("reduction read counters before the committed scan finished", work, err)
	}
	if work, err := store.advanceHistoricalInventoryWebScan(ctx, job, role, ring); err != nil || !work.ScanComplete || work.Scanned != 3 {
		t.Fatal("fixture did not commit the full source scan", work, err)
	}
	checkpoint, _, _, charge, scanCursor, _ := historicalProgressState(t, store, job)
	found := make(map[string]historicalInventoryWebTotal)
	for i, count := range []int{128, 3} {
		work, err := store.previewHistoricalInventoryWebReduction(ctx, job, role, ring, cursor)
		if err != nil || work.Scanned != count || work.Next.Done != (i == 1) {
			t.Fatal("unexpected bounded reduction", i, work, err)
		}
		if i == 0 && (work.Next.Pending == nil || work.Next.Pending.Provider != "synthetic.invalid" || work.Next.Pending.Devices < 127) {
			t.Fatal("large service was split into duplicate output totals", work.Next)
		}
		for _, total := range work.Totals {
			if _, duplicate := found[total.Provider]; duplicate {
				t.Fatal("service appeared more than once", total.Provider)
			}
			found[total.Provider] = total
		}
		cursor = work.Next
	}
	main, other := found["synthetic.invalid"], found["other.invalid"]
	if len(found) != 2 || main.Devices != 130 || main.Visits != 130 || main.Blocked != 33 ||
		!main.FirstAt.Equal(q.From) || !main.LastAt.Equal(q.From.Add(129*time.Microsecond)) ||
		other.Devices != 1 || other.Visits != 1 || other.Blocked != 0 || !other.FirstAt.Equal(q.From.Add(200*time.Microsecond)) ||
		!other.LastAt.Equal(other.FirstAt) {
		t.Fatal("exact per-service totals or minima/maxima were lost", found)
	}
	n, pages, stored, afterCharge, afterScanCursor, state := historicalProgressState(t, store, job)
	if n != checkpoint || pages != 0 || stored != 0 || state != "running" || afterCharge != charge || !bytes.Equal(afterScanCursor, scanCursor) {
		t.Fatal("private reduction wrote or published work")
	}

	tx, err := store.beginAuthorizedFrame(ctx, job, role)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	job, now, err := historicalFrameJob(ctx, tx, job)
	if err != nil {
		t.Fatal(err)
	}
	if work, err := historicalInventoryWebReductionBatchTx(ctx, tx, job, now, bytes.Repeat([]byte{71}, 32),
		q, q.From.Add(150*time.Microsecond), historicalInventoryWebReductionCursor{}); err != errHistoricalArtifactEvidence ||
		work.Scanned != 0 || len(work.Totals) != 0 {
		t.Fatal("a cutoff change disclosed partial or expired totals", work, err)
	}
}

func TestHistoricalInventoryWebReductionUsesBoundedPrimaryKeySeek(t *testing.T) {
	p, store := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	if err := initializeHistoricalInventoryWebParts(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	q := historicalQuery{Version: 1, Family: "inventory", From: now.Add(-2 * time.Hour), Until: now.Add(-time.Hour)}
	scope, _ := historicalAuditPrepare(t, p, q)
	seed, err := store.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(seed)
	// Fixed-size synthetic ciphertext is sufficient for this physical plan
	// check. The separate functional test decrypts parts written by the worker.
	if _, err = seed.Exec(ctx, `INSERT INTO public.historical_inventory_web_parts
 SELECT $1,$2,decode(repeat('00',32),'hex'),decode(lpad(to_hex(n),64,'0'),'hex'),1,decode(repeat('01',29),'hex')
 FROM generate_series(0,11999)n`, p.org, scope.Job); err != nil {
		t.Fatal(err)
	}
	if err = seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `ANALYZE public.historical_inventory_web_parts`); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, deep := range []bool{false, true} {
			func() {
				tx, err := store.begin(ctx, p.org)
				if err != nil {
					t.Fatal(err)
				}
				defer rollbackReadmodelWork(tx)
				if _, err = tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
					t.Fatal(err)
				}
				if _, err = tx.Exec(ctx, `SET LOCAL enable_seqscan=off; SET LOCAL enable_bitmapscan=off; SET LOCAL jit=off`); err != nil {
					t.Fatal(err)
				}
				name := fmt.Sprintf("web_reduce_%s_%t", mode, deep)
				types, params := "(uuid,uuid)", "($1,$2)"
				args := []any{pgx.QueryExecModeSimpleProtocol, p.org, scope.Job}
				if deep {
					types, params = "(uuid,uuid,bytea,bytea)", "($1,$2,decode($3,'hex'),decode($4,'hex'))"
					args = append(args, hex.EncodeToString(make([]byte, 32)), fmt.Sprintf("%064x", 11800))
				}
				if _, err = tx.Exec(ctx, `PREPARE `+name+types+` AS `+historicalInventoryWebReductionProbeSQL(deep)); err != nil {
					t.Fatal(err)
				}
				defer tx.Exec(ctx, `DEALLOCATE `+name)
				var wire []byte
				if err = tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE `+name+params, args...).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var plans []struct{ Plan map[string]any }
				if err = json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
					t.Fatal("invalid private reduction plan", err)
				}
				rows := 0.0
				indexed := false
				var visit func(map[string]any)
				visit = func(node map[string]any) {
					if node["Relation Name"] == historicalInventoryWebPartsName {
						n, _ := node["Actual Rows"].(float64)
						filtered, _ := node["Rows Removed by Filter"].(float64)
						loops, _ := node["Actual Loops"].(float64)
						rows += (n + filtered) * loops
						indexed = node["Index Name"] == "historical_inventory_web_parts_pkey"
					}
					for _, child := range historicalPlanChildren(node) {
						visit(child)
					}
				}
				visit(plans[0].Plan)
				if rows != 128 || !indexed {
					t.Fatal("reduction scan exceeded its bounded primary key range", mode, deep, rows, indexed)
				}
				var generic, custom int64
				if err = tx.QueryRow(ctx, `SELECT generic_plans,custom_plans FROM pg_prepared_statements WHERE name=$1`, name).Scan(&generic, &custom); err != nil ||
					(mode == "force_generic_plan" && generic == 0) || (mode == "force_custom_plan" && custom == 0) {
					t.Fatal("requested reduction plan mode not used", generic, custom, err)
				}
				t.Logf("historical_inventory_web_reduction_probe mode=%s deep=%t staged_parts=12000 rows=128 primary_key=true warm_fixture=true", mode, deep)
			}()
		}
	}
}
