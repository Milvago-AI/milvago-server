package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func historicalConversationDLPDetailFixture(t *testing.T, extra ...func(*projectionFixture, historicalQuery)) (*projectionFixture, historicalQuery, historicalJob, string) {
	t.Helper()
	p, q, job, ring := historicalConversationReadFixture(t, extra...)
	if e := initializeHistoricalDLPSourceEntry(context.Background(), p.admin, p.a.config.RuntimeRole); e != nil {
		t.Fatal(e)
	}
	h := &historicalAuditHTTP{app: p.a, keys: ring, reservation: 1 << 20, families: historicalFamilies{conversations: true}}
	p.a.sessionOnly("GET /api/test-conversation-dlp/{id}/pages/{page}/rows/{row}/members/{ordinal}", permEventsRead, h.bounded(h.conversationDLP))
	res := p.as("owner", "GET", "/api/test-historical-conversations/0", nil)
	requireHTTP(t, res, 200)
	var headers struct {
		Items []struct {
			Row     int
			Members int
		}
	}
	if e := json.Unmarshal(res.Body.Bytes(), &headers); e != nil {
		t.Fatal(e)
	}
	for _, header := range headers.Items {
		if header.Members == 133 {
			res = p.as("owner", "GET", fmt.Sprintf("/api/test-historical-members/%d/128", header.Row), nil)
			requireHTTP(t, res, 200)
			var body struct {
				Page struct {
					Items []struct {
						ID      string
						Ordinal uint64
						DLP     bool `json:"has_dlp"`
					}
				}
			}
			if e := json.Unmarshal(res.Body.Bytes(), &body); e != nil {
				t.Fatal(e)
			}
			for _, item := range body.Page.Items {
				if item.ID == "00000000-0000-0000-0000-000000000001" {
					if !item.DLP {
						t.Fatal("selected member lost its DLP presence")
					}
					return p, q, job, fmt.Sprintf("/api/test-conversation-dlp/%s/pages/0/rows/%d/members/%d", job.Scope.Job, header.Row, item.Ordinal)
				}
			}
		}
	}
	t.Fatal("fixture member missing")
	return p, q, job, ""
}

func TestHistoricalConversationDLPDetailTraceBindingAndOrder(t *testing.T) {
	now, root, job := historicalArtifactFixture()
	job.Purpose, job.Index = "request", 0
	q := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now}
	first := historicalConversationDLPTraceLocator{historicalTestID(78000), now.Add(-time.Minute), now.Add(time.Minute)}
	later := historicalConversationDLPTraceLocator{historicalTestID(78001), now.Add(-30 * time.Second), now.Add(2 * time.Hour)}
	v := historicalConversationDLPEvent{Scope: historicalConversationScope{historicalTestID(78002), "browser", "synthetic", "synthetic.invalid"}, Event: historicalEventLocator{ID: historicalTestID(78003), Device: historicalTestID(78002), At: now.Add(-10 * time.Minute)}, Key: "conv:synthetic", Until: first.Until, Counted: true, Trace: &first}
	b := v
	b.Until, b.Trace = later.Until, &later
	a, e := mergeHistoricalConversationDLPEvent(v, b, q)
	if e != nil {
		t.Fatal(e)
	}
	reversed, e := mergeHistoricalConversationDLPEvent(b, v, q)
	if e != nil || !reflect.DeepEqual(a, reversed) || !a.Until.Equal(later.Until) || a.Trace.ID != first.ID {
		t.Fatal("first trace/max expiry are order dependent", e)
	}
	tokens, cipher, e := sealHistoricalConversationDLPEvent(now, root, job, q, 1, a)
	if e != nil {
		t.Fatal(e)
	}
	decoded, e := openHistoricalConversationDLPEvent(now, root, job, q, tokens, 1, cipher)
	if e != nil || !reflect.DeepEqual(decoded, a) {
		t.Fatal("trace context roundtrip", e)
	}
	if _, e = openHistoricalConversationDLPEvent(now, root, job, q, tokens, 2, cipher); e == nil {
		t.Fatal("trace checkpoint substitution")
	}
	unknown := v
	unknown.Trace = nil
	merged, e := mergeHistoricalConversationDLPEvent(v, unknown, q)
	if e != nil || merged.Trace != nil {
		t.Fatal("legacy missing locator invented attribution")
	}
	bad := v
	changed := first
	changed.ID = "data:image/png;base64,fake"
	bad.Trace = &changed
	if _, _, e = sealHistoricalConversationDLPEvent(now, root, job, q, 1, bad); e == nil {
		t.Fatal("mistyped trace locator accepted")
	}
	f := historicalConversationFact{ID: v.Event.ID, Device: v.Event.Device, At: v.Event.At, Kind: "prompt", Source: "browser", Tool: "synthetic", Provider: "synthetic.invalid", Characters: 1}
	counts := historicalConversationCountsFromFact(historicalConversationResolvedFact{Fact: f, InitialKey: v.Key}, tokens.Scope)
	one, _ := historicalConversationMemberDigest(counts)
	counts.DLPEvents, counts.DLPValidUntil = 1, a.Until
	two, _ := historicalConversationMemberDigest(counts)
	if one == two {
		t.Fatal("membership proof ignores DLP completeness")
	}
}

func TestHistoricalConversationDLPDetailCurrentSnapshotShapeAndAudit(t *testing.T) {
	p, q, job, path := historicalConversationDLPDetailFixture(t)
	ctx := context.Background()
	check := func() {
		t.Helper()
		res := p.as("owner", "GET", path, nil)
		requireHTTP(t, res, 200)
		var body struct {
			State   string    `json:"dlp_state"`
			Trace   DLPTrace  `json:"dlp"`
			Expires time.Time `json:"dlp_expires_at"`
		}
		if e := json.Unmarshal(res.Body.Bytes(), &body); e != nil || body.State != "available" || body.Trace.Fingerprint != strings.Repeat("c", 64) || len(body.Trace.Decisions) != 0 || !body.Expires.After(time.Now()) || body.Expires.After(time.Now().Add(31*time.Second)) {
			t.Fatal("wrong frozen attribution", e, res.Body.String())
		}
		p.scan(t, "DLP detail", res.Body.Bytes())
	}
	check()
	if _, e := p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('d',64),'{}')`, p.org); e != nil {
		t.Fatal(e)
	}
	if _, e := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,device_id,event_id,event_occurred_at,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at) VALUES($1,$2,$3,'00000000-0000-0000-0000-000000000001',$4,$5,'browser',repeat('d',64),'observe','unknown','[]',clock_timestamp()+interval '1 day')`, p.org, historicalTestID(78004), p.device, q.From.Add(time.Hour), q.From.Add(45*time.Minute)); e != nil {
		t.Fatal(e)
	}
	check() // A late receipt with an earlier occurrence cannot replace the trace.
	var xid string
	if e := p.admin.QueryRow(ctx, `SELECT admitted_xid::text FROM public.dlp_registry WHERE organization_id=$1 AND id=$2`, p.org, historicalTestID(57002)).Scan(&xid); e != nil {
		t.Fatal(e)
	}
	if _, e := p.admin.Exec(ctx, `UPDATE public.dlp_registry SET admitted_xid=pg_current_xact_id() WHERE organization_id=$1 AND id=$2`, p.org, historicalTestID(57002)); e != nil {
		t.Fatal(e)
	}
	requireHTTP(t, p.as("owner", "GET", path, nil), 409)
	if _, e := p.admin.Exec(ctx, `UPDATE public.dlp_registry SET admitted_xid=$3::xid8 WHERE organization_id=$1 AND id=$2`, p.org, historicalTestID(57002), xid); e != nil {
		t.Fatal(e)
	}
	check()
	if _, e := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET decisions=jsonb_build_array(jsonb_build_object('oversized',repeat('x',131073))) WHERE organization_id=$1 AND id=$2`, p.org, historicalTestID(57002)); e != nil {
		t.Fatal(e)
	}
	requireHTTP(t, p.as("owner", "GET", path, nil), 409)
	if _, e := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET decisions='[]' WHERE organization_id=$1 AND id=$2`, p.org, historicalTestID(57002)); e != nil {
		t.Fatal(e)
	}
	if _, e := p.admin.Exec(ctx, `CREATE FUNCTION public.reject_historical_dlp_detail_audit() RETURNS trigger LANGUAGE plpgsql AS $fault$ BEGIN IF NEW.action='history.read' THEN RAISE EXCEPTION 'synthetic DLP detail audit fault';END IF;RETURN NEW;END $fault$;CREATE TRIGGER reject_historical_dlp_detail_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.reject_historical_dlp_detail_audit()`); e != nil {
		t.Fatal(e)
	}
	res := p.as("owner", "GET", path, nil)
	requireHTTP(t, res, 500)
	if strings.Contains(res.Body.String(), `"dlp":`) {
		t.Fatal("audit failure disclosed DLP trace")
	}
	_ = job
}

func TestHistoricalConversationDLPDetailExpiryDoesNotBecomeAbsence(t *testing.T) {
	p, _, job, path := historicalConversationDLPDetailFixture(t, func(p *projectionFixture, q historicalQuery) {
		if tag, e := p.admin.Exec(context.Background(), `UPDATE public.dlp_decisions SET expires_at=clock_timestamp()+interval '45 seconds' WHERE organization_id=$1 AND id=$2`, p.org, historicalTestID(57002)); e != nil || tag.RowsAffected() != 1 {
			t.Fatal(e)
		}
	})
	requireHTTP(t, p.as("owner", "GET", path, nil), 200)
	var until time.Time
	if e := p.admin.QueryRow(context.Background(), `SELECT expires_at FROM public.dlp_decisions WHERE organization_id=$1 AND id=$2`, p.org, historicalTestID(57002)).Scan(&until); e != nil {
		t.Fatal(e)
	}
	wait := time.Until(until) + 30*time.Millisecond
	if wait < 0 || wait > 50*time.Second {
		t.Fatal("expiry fixture outside its bounded wait", wait)
	}
	<-time.After(wait)
	// Other policies still retain this event and the complete count stays valid.
	res := p.as("owner", "GET", "/api/test-historical-conversations/0", nil)
	requireHTTP(t, res, 200)
	if !strings.Contains(res.Body.String(), `"dlp_events":130`) {
		t.Fatal("expiry test lost the independent count")
	}
	res = p.as("owner", "GET", path, nil)
	requireHTTP(t, res, 409)
	if strings.Contains(res.Body.String(), `"dlp_state":"absent"`) || strings.Contains(res.Body.String(), `"dlp":`) {
		t.Fatal("expired attribution was silently changed to absence")
	}
	var retained bool
	if e := p.admin.QueryRow(context.Background(), `SELECT EXISTS(SELECT 1 FROM public.dlp_decisions WHERE organization_id=$1 AND id=$2) AND EXISTS(SELECT 1 FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$3 AND state='complete')`, p.org, historicalTestID(57002), job.Scope.Job).Scan(&retained); e != nil || !retained {
		t.Fatal("expiry depended on deleting physical evidence", e)
	}
}

func TestHistoricalConversationDLPDetailEntryRejectsDrift(t *testing.T) {
	p, _, _, path := historicalConversationDLPDetailFixture(t)
	ctx := context.Background()
	requireHTTP(t, p.as("admin", "GET", path, nil), 404)
	requireHTTP(t, p.as("key", "GET", path, nil), 403)
	for _, change := range []struct{ apply, restore string }{
		{`GRANT EXECUTE ON FUNCTION ` + historicalConversationDLPReceiptEntry + ` TO PUBLIC`, `REVOKE ALL ON FUNCTION ` + historicalConversationDLPReceiptEntry + ` FROM PUBLIC`},
		{`ALTER FUNCTION ` + historicalConversationDLPReceiptEntry + ` SECURITY INVOKER`, `ALTER FUNCTION ` + historicalConversationDLPReceiptEntry + ` SECURITY DEFINER`},
		{`CREATE FUNCTION public.historical_conversation_dlp_receipt(boolean) RETURNS boolean LANGUAGE sql AS 'SELECT $1'`, `DROP FUNCTION public.historical_conversation_dlp_receipt(boolean)`},
	} {
		if _, e := p.admin.Exec(ctx, change.apply); e != nil {
			t.Fatal(e)
		}
		requireHTTP(t, p.as("owner", "GET", path, nil), 409)
		if e := initializeHistoricalConversationAPI(ctx, p.admin, p.a.config.RuntimeRole); e == nil {
			t.Fatal("drift silently repaired")
		}
		if _, e := p.admin.Exec(ctx, change.restore); e != nil {
			t.Fatal(e)
		}
		if e := initializeHistoricalConversationAPI(ctx, p.admin, p.a.config.RuntimeRole); e != nil {
			t.Fatal("exact restoration failed", e)
		}
	}
	tx := historicalRuntimeTx(t, p.observabilityFixture, true)
	defer rollbackReadmodelWork(tx)
	var granted bool
	if e := tx.QueryRow(ctx, `SELECT has_table_privilege(current_user,'public.dlp_registry','SELECT')`).Scan(&granted); e != nil || granted {
		t.Fatal("receipt predicate granted raw registry access", granted, e)
	}
}

func TestHistoricalConversationDLPDetailMissingMarkerRefusesMembership(t *testing.T) {
	p, store, q, claimed := historicalOutputFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	k, e := historicalConversationIdentityTokens(time.Now(), bytes.Repeat([]byte{71}, 32), claimed.Scope, historicalConversationScope{p.device, "browser", "synthetic", "chatgpt.com"}, historicalEventLocator{ID: "00000000-0000-0000-0000-000000000003", Device: p.device, At: q.From.Add(time.Hour)})
	if e != nil {
		t.Fatal(e)
	}
	if tag, e := p.admin.Exec(ctx, `DELETE FROM public.historical_conversation_dlp_events WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, claimed.Scope.Job, k.Scope[:], k.Event[:]); e != nil || tag.RowsAffected() != 1 {
		t.Fatal(e)
	}
	done := false
	for range 16 {
		w, e := store.advanceHistoricalConversationOutputSort(ctx, claimed, p.a.config.RuntimeRole, ring, "members")
		if e != nil {
			t.Fatal(e)
		}
		if w.ScanComplete {
			done = true
			break
		}
	}
	if !done {
		t.Fatal("source did not complete")
	}
	if e := initializeHistoricalConversationMembers(ctx, p.admin, p.a.config.RuntimeRole); e != nil {
		t.Fatal(e)
	}
	for range 8 {
		before := contextStageJob(t, store, claimed, p.a.config.RuntimeRole)
		_, e := store.advanceHistoricalConversationMembers(ctx, claimed, p.a.config.RuntimeRole, ring)
		if e != nil {
			if e != errHistoricalArtifactEvidence {
				t.Fatal(e)
			}
			after := contextStageJob(t, store, claimed, p.a.config.RuntimeRole)
			if before.Checkpoint != after.Checkpoint || before.Used != after.Used || !bytes.Equal(before.Cursor, after.Cursor) || after.Pages != 0 {
				t.Fatal("missing DLP marker committed a partial frame")
			}
			return
		}
	}
	t.Fatal("DLP count/proof mismatch was accepted")
}

func TestHistoricalConversationDLPDetailFixedDayPointPlans(t *testing.T) {
	p, q, _, _ := historicalConversationDLPDetailFixture(t)
	ctx := context.Background()
	if _, e := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at) SELECT $1,lpad(to_hex(90000+n),32,'0')::uuid,$2,'browser',repeat('c',64),'observe','unknown','[]',clock_timestamp()+interval '1 day' FROM generate_series(1,10000)n`, p.org, q.From.Add(5*time.Hour)); e != nil {
		t.Fatal(e)
	}
	if _, e := p.admin.Exec(ctx, `ANALYZE public.dlp_decisions`); e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		tx := historicalRuntimeTx(t, p.observabilityFixture, true)
		if _, e := tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); e != nil {
			rollbackReadmodelWork(tx)
			t.Fatal(e)
		}
		var wire []byte
		name := "historical_conversation_dlp_detail_point"
		if _, e := tx.Exec(ctx, `PREPARE `+name+`(uuid,uuid,timestamptz,uuid,uuid,timestamptz) AS `+historicalConversationDLPResultSQL(q.From.Add(5*time.Hour))); e != nil {
			rollbackReadmodelWork(tx)
			t.Fatal(e)
		}
		e := tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE `+name+`($1,$2,$3,$4,$5,$6)`, pgx.QueryExecModeSimpleProtocol, p.org, historicalTestID(57002), q.From.Add(5*time.Hour), p.device, "00000000-0000-0000-0000-000000000001", q.From.Add(time.Hour)).Scan(&wire)
		var generic, custom int64
		if e == nil {
			e = tx.QueryRow(ctx, `SELECT generic_plans,custom_plans FROM pg_prepared_statements WHERE name=$1`, name).Scan(&generic, &custom)
		}
		_, _ = tx.Exec(ctx, `DEALLOCATE `+name)
		rollbackReadmodelWork(tx)
		if e != nil {
			t.Fatal(e)
		}
		if mode == "force_generic_plan" && generic == 0 || mode == "force_custom_plan" && custom == 0 {
			t.Fatal("requested plan mode was not exercised", mode, generic, custom)
		}
		var plans []struct{ Plan map[string]any }
		if e = json.Unmarshal(wire, &plans); e != nil || len(plans) != 1 {
			t.Fatal(e)
		}
		relations := map[string]bool{}
		indexed := false
		var walk func(map[string]any)
		walk = func(n map[string]any) {
			if relation, ok := n["Relation Name"].(string); ok && strings.HasPrefix(relation, "dlp_decisions_") {
				relations[relation] = true
				kind, _ := n["Node Type"].(string)
				condition, _ := n["Index Cond"].(string)
				indexed = indexed || (kind == "Index Scan" || kind == "Index Only Scan") && strings.Contains(condition, "organization_id") && strings.Contains(condition, "occurred_at") && strings.Contains(condition, "id")
				if removed, _ := n["Rows Removed by Filter"].(float64); removed > 1 {
					t.Fatal("point query filtered unrelated physical rows", mode, removed)
				}
			}
			if children, ok := n["Plans"].([]any); ok {
				for _, child := range children {
					walk(child.(map[string]any))
				}
			}
		}
		walk(plans[0].Plan)
		if len(relations) != 1 || !indexed {
			t.Fatal("point query lost fixed-day pruning or full PK lookup", mode, string(wire))
		}
		hits, _ := plans[0].Plan["Shared Hit Blocks"].(float64)
		reads, _ := plans[0].Plan["Shared Read Blocks"].(float64)
		if hits+reads > 96 {
			t.Fatal("point query read unbounded unrelated pages", mode, hits+reads)
		}
	}
}
