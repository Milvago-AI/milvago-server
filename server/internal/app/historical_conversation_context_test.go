package app

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/jackc/pgx/v5"
	"strings"
	"testing"
	"time"
)

func historicalContextFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery, historicalJob, historicalConversationFactTokens) {
	t.Helper()
	return historicalContextRetentionFixture(t, 7)
}

func historicalContextRetentionFixture(t *testing.T, retention int) (*projectionFixture, *historicalJobStore, historicalQuery, historicalJob, historicalConversationFactTokens) {
	t.Helper()
	p, store, q := historicalEventWorkerFixture(t)
	q.Family = "conversations"
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=$2 WHERE organization_id=$1`, p.org, retention); err != nil {
		t.Fatal(err)
	}
	if err := initializeHistoricalConversationFacts(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	historicalEventWorkerSeed(t, p, q, 270)
	for i, at := range []time.Time{q.From.Add(-2 * time.Hour), q.Until.Add(2 * time.Hour)} {
		if _, err := p.admin.Exec(ctx, historicalEventFixtureInsert, p.org, p.device, historicalTestID(4800+i), at); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET correlation_id='synthetic-context-link' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity)
 SELECT $1,$2,lpad(to_hex(n+12000),32,'0')::uuid,$3,'prompt','synthetic.invalid','different-tool','browser','observed',1,1,'unknown' FROM generate_series(1,200)n`, p.org, p.device, q.From.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	historicalAuditPrepare(t, p, q)
	job, err := store.claim(ctx, p.org, historicalTestID(4802))
	if err != nil {
		t.Fatal(err)
	}
	ring := historicalAuditWorkerRing(t)
	done := false
	for range 8 {
		work, e := store.advanceHistoricalConversationScan(ctx, job, p.a.config.RuntimeRole, ring)
		if e != nil {
			t.Fatal(e)
		}
		if work.ScanComplete {
			done = true
			break
		}
	}
	if !done {
		t.Fatal("selected-source scan did not complete")
	}
	// These hashes identify a fact selected by the actual source stage, not an
	// invented device/scope supplied to a context-wide reader.
	// Choose the intended tool from decrypted selected facts; the other selected
	// tool provides a regression against accidentally reading a whole device.
	tx, err := store.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	rows, err := tx.Query(ctx, `SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job)
	if err != nil {
		rollbackReadmodelWork(tx)
		t.Fatal(err)
	}
	defer rows.Close()
	var selected historicalConversationFactTokens
	found := false
	for rows.Next() {
		var a, b, wire []byte
		var n uint32
		if err = rows.Scan(&a, &b, &n, &wire); err != nil {
			t.Fatal(err)
		}
		key := historicalConversationFactTokens{Scope: [32]byte(a), Event: [32]byte(b)}
		f, e := openHistoricalConversationFact(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q, key, n, wire)
		if e != nil {
			t.Fatal(e)
		}
		if f.Tool == "synthetic" {
			selected = key
			found = true
			break
		}
	}
	rows.Close()
	rollbackReadmodelWork(tx)
	if !found {
		t.Fatal("missing selected scope")
	}
	if _, err = p.admin.Exec(ctx, historicalEventFixtureInsert, p.org, p.device, historicalTestID(4803), q.From.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	return p, store, q, job, selected
}

func historicalContextCall(t *testing.T, p *projectionFixture, store *historicalJobStore, job historicalJob, witness historicalConversationFactTokens, cursor historicalEventCursor) (historicalConversationSourceFrame, error) {
	t.Helper()
	ctx := context.Background()
	tx, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		return historicalConversationSourceFrame{}, err
	}
	defer rollbackReadmodelWork(tx)
	current, _, err := historicalFrameJob(ctx, tx, job)
	if err != nil {
		return historicalConversationSourceFrame{}, err
	}
	return historicalConversationContextBatch(ctx, tx, p.a.config.RuntimeRole, current, bytes.Repeat([]byte{71}, 32), witness, cursor)
}

func TestHistoricalConversationContextReadsRetainedOutsideWindowButNotLateOrForeignScope(t *testing.T) {
	p, store, _, job, witness := historicalContextFixture(t)
	var cursor historicalEventCursor
	found := map[string]bool{}
	scanned := 0
	for range 20 {
		frame, err := historicalContextCall(t, p, store, job, witness, cursor)
		if err != nil {
			t.Fatal(err)
		}
		if frame.Scanned > 128 || len(frame.Facts) > 128 {
			t.Fatal("unbounded context frame")
		}
		scanned += frame.Scanned
		for _, f := range frame.Facts {
			if found[f.ID] || f.Tool != "synthetic" || f.ID == historicalTestID(4803) {
				t.Fatal("duplicate, late or foreign-scope context fact", f.ID)
			}
			found[f.ID] = true
		}
		cursor = frame.Next
		if cursor.Done {
			break
		}
	}
	if !cursor.Done || len(found) != 272 || scanned != 273 || !found[historicalTestID(4800)] || !found[historicalTestID(4801)] {
		t.Fatal("context lost retained facts or admitted a later receipt", len(found), scanned, cursor)
	}
}

func TestHistoricalConversationContextPlansSeekExactScopeBeforeReceiptEnrichment(t *testing.T) {
	p, store, q, job, _ := historicalContextFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity)
 SELECT $1,$2,lpad(to_hex(n+30000),32,'0')::uuid,$3,'prompt','synthetic.invalid','foreign-scope','browser','observed',1,1,'unknown' FROM generate_series(1,12000)n`, p.org, p.device, q.From.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `ANALYZE public.shadow_events`); err != nil {
		t.Fatal(err)
	}
	plain, err := openHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, job.Request)
	if err != nil {
		t.Fatal(err)
	}
	request, _, err := decodeHistoricalRequest(time.Now(), job, plain)
	clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(frame)
		if _, err = frame.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
			t.Fatal(err)
		}
		if _, err = frame.Exec(ctx, `PREPARE historical_context_probe(uuid,uuid,text,text,text,timestamptz,timestamptz,boolean,timestamptz,uuid,pg_snapshot) AS `+historicalConversationContextProbeSQL(q.From, false)); err != nil {
			t.Fatal(err)
		}
		var wire []byte
		err = frame.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE historical_context_probe($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, pgx.QueryExecModeSimpleProtocol, p.org, p.device, "browser", "synthetic", "synthetic.invalid", q.From, q.Until, false, q.From, "00000000-0000-0000-0000-000000000000", request.Snapshot).Scan(&wire)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = frame.Exec(ctx, `DEALLOCATE historical_context_probe`); err != nil {
			t.Fatal(err)
		}
		rollbackReadmodelWork(frame)
		var plans []struct{ Plan map[string]any }
		if json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
			t.Fatal("invalid context plan")
		}
		var scanned, receipts float64
		days := map[string]bool{}
		var walk func(map[string]any)
		walk = func(node map[string]any) {
			relation, _ := node["Relation Name"].(string)
			loops, _ := node["Actual Loops"].(float64)
			rows, _ := node["Actual Rows"].(float64)
			filtered, _ := node["Rows Removed by Filter"].(float64)
			if loops > 0 && (strings.HasPrefix(relation, "shadow_events_d") || relation == "shadow_events_overflow") {
				days[relation] = true
				scanned += (rows + filtered) * loops
			}
			if strings.HasPrefix(relation, "event_registry_h") {
				receipts += rows * loops
			}
			for _, child := range historicalPlanChildren(node) {
				walk(child)
			}
		}
		walk(plans[0].Plan)
		if scanned != 128 || receipts != 128 || len(days) != 1 {
			t.Fatal("context scanned unrelated scopes or days", mode, scanned, receipts, len(days))
		}
		t.Logf("context_plan mode=%s source=128 receipts=128 days=1 foreign_scope_rows=12200 warm_fixture=true", mode)
	}
}

func TestHistoricalConversationContextRequiresSelectedWitnessAndIntactIndex(t *testing.T) {
	p, store, _, job, witness := historicalContextFixture(t)
	if _, err := historicalContextCall(t, p, store, job, witness, historicalEventCursor{}); err != nil {
		t.Fatal("valid context index refused", err)
	}
	bad := witness
	bad.Event[0] ^= 1
	if _, err := historicalContextCall(t, p, store, job, bad, historicalEventCursor{}); err == nil {
		t.Fatal("invented scope witness read context")
	}
	if _, err := historicalContextCall(t, p, store, job, witness, historicalEventCursor{Day: time.Now(), Set: true, ID: historicalTestID(4804), Device: historicalTestID(4805)}); err == nil {
		t.Fatal("foreign device cursor accepted")
	}
	// A missing index must fail instead of silently walking the entire retained day.
	if _, err := p.admin.Exec(context.Background(), `ALTER INDEX public.shadow_events_conversation_scope_headers RENAME TO synthetic_context_index_removed`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP INDEX IF EXISTS public.shadow_events_conversation_scope_headers; ALTER INDEX public.synthetic_context_index_removed RENAME TO shadow_events_conversation_scope_headers`); err != nil {
			t.Error(err)
		}
	})
	if _, err := historicalContextCall(t, p, store, job, witness, historicalEventCursor{}); err == nil {
		t.Fatal("missing context index accepted")
	}
	if _, err := p.admin.Exec(context.Background(), `CREATE INDEX shadow_events_conversation_scope_headers
 ON public.shadow_events(organization_id,device_id,source COLLATE "C",tool,provider,occurred_at,id)
 INCLUDE(kind,conversation_id,correlation_id,characters,collaborator_id)
 WHERE NOT(kind='navigation' AND conversation_id='' AND correlation_id='')`); err != nil {
		t.Fatal(err)
	}
	if _, err := historicalContextCall(t, p, store, job, witness, historicalEventCursor{}); err == nil {
		t.Fatal("incompatible index collation accepted")
	}
}
