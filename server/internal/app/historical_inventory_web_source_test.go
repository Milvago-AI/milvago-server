package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func historicalInventoryWebFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery) {
	t.Helper()
	p, store, q := historicalEventFixture(t)
	q.Family = "inventory"
	q.Until = q.From.Add(24 * time.Hour)
	for range 64 {
		pass, err := prepareReadmodelSourceIndexBatch(context.Background(), p.admin, "inventory_web_history")
		if err != nil {
			t.Fatal(err)
		}
		if pass.Ready {
			return p, store, q
		}
	}
	t.Fatal("inventory web history index preparation did not finish")
	return nil, nil, historicalQuery{}
}

func TestHistoricalInventoryWebDeltasKeepDistinctDevicesAndExcludeLateAdmissions(t *testing.T) {
	p, store, q := historicalInventoryWebFixture(t)
	ctx := context.Background()
	var other string
	if err := p.admin.QueryRow(ctx, `INSERT INTO public.devices(organization_id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,'','synthetic','0','approved') RETURNING id`, p.org, hash(randomToken())).Scan(&other); err != nil {
		t.Fatal(err)
	}
	const fixtureInsert = `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,detector)
 VALUES($1,$2,$3,$4,'navigation','synthetic.invalid','synthetic','browser','blocked',1,0,'unknown','presence')`
	for _, device := range []string{p.device, other} {
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,detector)
 SELECT $1,$2,lpad(to_hex(n),32,'0')::uuid,$3::timestamptz+n*interval '1 microsecond',
 'navigation',CASE WHEN n%2=0 THEN 'synthetic.invalid' ELSE 'other.invalid' END,
 'synthetic','browser',CASE WHEN n%4=0 THEN 'blocked' ELSE 'observed' END,1,0,'unknown','presence'
 FROM generate_series(0,129)n`, p.org, device, q.From); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, historicalEventFixtureInsert, p.org, p.device, historicalTestID(1501), q.From); err != nil {
		t.Fatal(err)
	}
	late, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(late)
	if _, err = late.Exec(ctx, fixtureInsert, p.org, p.device, historicalTestID(1502), q.From.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, request := historicalAuditPrepare(t, p, q)
	if err = late.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, fixtureInsert, p.org, p.device, historicalTestID(1503), q.From.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	job, err := store.claim(ctx, p.org, historicalTestID(1504))
	if err != nil {
		t.Fatal(err)
	}
	var cursor historicalEventCursor
	counts := map[string]historicalInventoryWebDelta{}
	for i, want := range []int{128, 128, 6} {
		frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		batch, err := historicalInventoryWebCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, q, request.Snapshot, cursor)
		rollbackReadmodelWork(frame)
		if err != nil || batch.Scanned != want || batch.Next.Done != (i == 2) {
			t.Fatal("incorrect bounded inventory source page", i, batch, err)
		}
		for _, delta := range batch.Deltas {
			if delta.Provider != "synthetic.invalid" || (delta.Device != p.device && delta.Device != other) || delta.Visits < 1 || delta.Blocked > delta.Visits {
				t.Fatal("inventory source returned an unapproved group", delta)
			}
			count := counts[delta.Device]
			if count.Visits == 0 {
				count.FirstAt = delta.FirstAt
			}
			count.LastAt = delta.LastAt
			count.Visits += delta.Visits
			count.Blocked += delta.Blocked
			counts[delta.Device] = count
		}
		cursor = batch.Next
	}
	for _, device := range []string{p.device, other} {
		count := counts[device]
		if count.Visits != 65 || count.Blocked != 33 || !count.FirstAt.Equal(q.From) || !count.LastAt.Equal(q.From.Add(128*time.Microsecond)) {
			t.Fatal("web contribution lost count, blocked flag, minima or maxima", count)
		}
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id='00000000-0000-0000-0000-000000000000'`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(frame)
	batch, err := historicalInventoryWebCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, q, request.Snapshot, historicalEventCursor{})
	if err != errHistoricalArtifactEvidence || batch.Scanned != 0 || len(batch.Deltas) != 0 {
		t.Fatal("missing receipt left partial aggregate contributions", batch, err)
	}
}

func TestHistoricalInventoryWebPlansReadOnlyOneBoundedPresenceLeaf(t *testing.T) {
	p, _, q := historicalInventoryWebFixture(t)
	ctx := context.Background()
	seed := func(detector string) {
		t.Helper()
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,detector)
 SELECT $1,$2,lpad(to_hex(n),32,'0')::uuid,$3,'navigation','synthetic.invalid','synthetic','browser','observed',1,0,'unknown',$4
 FROM generate_series($5::integer,$5::integer+11999)n`, p.org, p.device, q.From, detector, map[string]int{"presence": 0, "capture": 12000}[detector]); err != nil {
			t.Fatal(err)
		}
	}
	seed("presence")
	seed("capture")
	if _, err := p.admin.Exec(ctx, `ANALYZE public.shadow_events`); err != nil {
		t.Fatal(err)
	}
	var snapshot, leafIndex string
	if err := p.admin.QueryRow(ctx, `SELECT pg_current_snapshot()::text,c.relname FROM pg_inherits h JOIN pg_class c ON c.oid=h.inhrelid
 JOIN pg_index i ON i.indexrelid=c.oid WHERE h.inhparent='public.shadow_events_presence_history_order'::regclass AND i.indrelid=to_regclass($1)`,
		"milvago_storage.shadow_events_d"+q.From.Format("20060102")).Scan(&snapshot, &leafIndex); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, deep := range []bool{false, true} {
			func() {
				tx, err := tenantTx(ctx, p.admin, p.org)
				if err != nil {
					t.Fatal(err)
				}
				defer rollbackReadmodelWork(tx)
				if _, err = tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
					t.Fatal(err)
				}
				name := fmt.Sprintf("inventory_web_%s_%t", mode, deep)
				if _, err = tx.Exec(ctx, `PREPARE `+name+`(uuid,timestamptz,timestamptz,boolean,timestamptz,uuid,uuid,pg_snapshot,text[],uuid[]) AS `+historicalInventoryWebProbeSQL(q.From, deep)); err != nil {
					t.Fatal(err)
				}
				defer tx.Exec(ctx, `DEALLOCATE `+name)
				id := "00000000-0000-0000-0000-000000000000"
				if deep {
					id = "00000000-0000-0000-0000-000000001770"
				}
				var wire []byte
				if err = tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE `+name+`($1,$2,$3,$4,$2,$5,$6,$7,ARRAY['absent.invalid'],NULL)`,
					pgx.QueryExecModeSimpleProtocol, p.org, q.From, q.Until, deep, id, p.device, snapshot).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var plans []struct{ Plan map[string]any }
				if err = json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
					t.Fatal("invalid inventory web plan", err)
				}
				days := map[string]bool{}
				scanned, receipts := 0.0, 0.0
				indexed := false
				var walk func(map[string]any)
				walk = func(node map[string]any) {
					relation, _ := node["Relation Name"].(string)
					loops, _ := node["Actual Loops"].(float64)
					rows, _ := node["Actual Rows"].(float64)
					filtered, _ := node["Rows Removed by Filter"].(float64)
					if loops > 0 && strings.HasPrefix(relation, "shadow_events_") {
						days[relation] = true
						scanned += (rows + filtered) * loops
						indexed = indexed || node["Index Name"] == leafIndex
					}
					if strings.HasPrefix(relation, "event_registry_h") {
						receipts += rows * loops
					}
					for _, child := range historicalPlanChildren(node) {
						walk(child)
					}
				}
				walk(plans[0].Plan)
				if scanned != 128 || receipts != 128 || len(days) != 1 || !indexed {
					t.Fatal("inventory web source exceeded its partial native index", scanned, receipts, days, indexed)
				}
				var generic, custom int64
				if err = tx.QueryRow(ctx, `SELECT generic_plans,custom_plans FROM pg_prepared_statements WHERE name=$1`, name).Scan(&generic, &custom); err != nil ||
					(mode == "force_generic_plan" && generic == 0) || (mode == "force_custom_plan" && custom == 0) {
					t.Fatal("requested web inventory plan not used", generic, custom, err)
				}
				t.Logf("historical_inventory_web_native_probe mode=%s deep=%t total_facts=24000 presence_facts=12000 source_scanned=128 receipts=128 native_days=1 partial_index=true warm_fixture=true sla_qualification=false", mode, deep)
			}()
		}
	}
}
