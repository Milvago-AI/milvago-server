package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestHistoricalConversationDLPFilterWorkerHTTPAndCurrentProtectedDisclosure(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 270, true)
	ctx := context.Background()
	split, matched := historicalConversationFilterDecisions()
	if _, err := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET decisions=$2 WHERE organization_id=$1`, p.org, matched); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,device_id,event_id,event_occurred_at,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at)
 SELECT $1,lpad(to_hex(n+83000),32,'0')::uuid,$2,lpad(to_hex(n),32,'0')::uuid,$3,$4,'browser',repeat('c',64),'observe','observed',
 CASE WHEN (n-1)%3=0 THEN $5::jsonb ELSE $6::jsonb END,clock_timestamp()+interval '1 day' FROM generate_series(2,270)n`, p.org, p.device, q.From.Add(time.Hour), q.From.Add(2*time.Hour), matched, split); err != nil {
		t.Fatal(err)
	}
	q.Filters.Conversation = &historicalConversationFilters{DLPRule: "^SYNTHETIC-A$", DLPMode: "active", DLPConsequence: "block", DLPOutcome: "observed", Regex: []string{"dlp_rule"}}
	// An older, longer-lived unrelated policy must not replace matching
	// attribution or extend the matching decision's lifetime.
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('d',64),'{}')`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,device_id,event_id,event_occurred_at,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at)
 VALUES($1,$2,$3,'00000000-0000-0000-0000-000000000001',$4,$5,'browser',repeat('d',64),'observe','observed',$6,clock_timestamp()+interval '2 days')`, p.org, historicalTestID(83999), p.device, q.From.Add(time.Hour), q.From.Add(30*time.Minute), split); err != nil {
		t.Fatal(err)
	}
	wire, _ := json.Marshal(q)
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(83001), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	work, stop := context.WithTimeout(ctx, 60*time.Second)
	done := make(chan error, 1)
	go func() {
		done <- RunHistoricalWorker(work, Config{Role: RoleHistoricalWorker, MigrationURL: p.admin.Config().ConnConfig.ConnString(), HistoricalConversations: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	t.Cleanup(func() {
		stop()
		select {
		case err := <-done:
			if err != nil {
				t.Error("historical worker stopped with an error", err)
			}
		case <-time.After(6 * time.Second):
			t.Error("historical worker did not join")
		}
	})
	for {
		var state string
		if err := p.admin.QueryRow(work, `SELECT state FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state == "complete" {
			break
		}
		if state == "failed" {
			t.Fatal("DLP-filtered historical job failed")
		}
		select {
		case <-work.Done():
			t.Fatal("DLP-filtered worker did not complete", work.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	base := "/api/history/jobs/" + id + "/pages/0"
	page := historicalHTTPCall(p, "owner", "GET", base, nil, "", nil)
	requireHTTP(t, page, 200)
	var headers struct {
		Items []struct {
			Events  int       `json:"events"`
			DLP     int       `json:"dlp_events"`
			Members int       `json:"members"`
			Last    time.Time `json:"last_at"`
		}
	}
	if err := json.Unmarshal(page.Body.Bytes(), &headers); err != nil || len(headers.Items) != 1 || headers.Items[0].Events != 90 || headers.Items[0].DLP != 90 || headers.Items[0].Members != 90 || !headers.Items[0].Last.Equal(q.From.Add(time.Hour)) {
		t.Fatal("DLP header totals changed", err, page.Body.String())
	}
	messages := historicalHTTPCall(p, "owner", "GET", base+"/conversations/0/messages/0", nil, "", nil)
	requireHTTP(t, messages, 200)
	var members struct {
		Items []struct {
			ID      string `json:"id"`
			Ordinal uint64 `json:"ordinal"`
			DLP     bool   `json:"has_dlp"`
		}
		Total uint64 `json:"total"`
	}
	if err := json.Unmarshal(messages.Body.Bytes(), &members); err != nil || len(members.Items) != 90 || members.Total != 90 {
		t.Fatal("DLP member page is incomplete", err, messages.Body.String())
	}
	var first uint64
	for _, item := range members.Items {
		n, err := strconv.ParseUint(strings.TrimPrefix(item.ID, "00000000-0000-0000-0000-"), 16, 32)
		if err != nil || n < 1 || n > 270 || (n-1)%3 != 0 || !item.DLP {
			t.Fatal("split-decision event entered the historical result", item, err)
		}
		if n == 1 {
			first = item.Ordinal
		}
	}
	if first == 0 {
		t.Fatal("first selected event missing")
	}
	member := fmt.Sprintf("%s/conversations/0/members/%d", base, first)
	content := historicalHTTPCall(p, "owner", "GET", member+"/content", nil, "", nil)
	requireHTTP(t, content, 200)
	var shown struct {
		State string `json:"content_state"`
	}
	if err := json.Unmarshal(content.Body.Bytes(), &shown); err != nil || shown.State != "available" {
		t.Fatal("current authorized text unavailable", err, content.Body.String())
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", member+"/identity", nil, "", nil), 200)
	dlp := historicalHTTPCall(p, "owner", "GET", member+"/dlp", nil, "", nil)
	requireHTTP(t, dlp, 200)
	var trace struct {
		DLP DLPTrace `json:"dlp"`
	}
	if err := json.Unmarshal(dlp.Body.Bytes(), &trace); err != nil || trace.DLP.Fingerprint != strings.Repeat("c", 64) || len(trace.DLP.Decisions) != 1 || trace.DLP.Decisions[0].RuleID != "synthetic-a" || trace.DLP.Decisions[0].Consequence != "block" {
		t.Fatal("unrelated policy replaced matching attribution", err, dlp.Body.String())
	}
	// Selection is frozen, but no protected disclosure may use stale DLP
	// predicate evidence after the current decision changes.
	if _, err := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET decisions=$2 WHERE organization_id=$1 AND event_id='00000000-0000-0000-0000-000000000001'`, p.org, split); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"content", "identity", "dlp"} {
		denied := historicalHTTPCall(p, "owner", "GET", member+"/"+kind, nil, "", nil)
		if denied.Code != 404 && denied.Code != 409 {
			t.Fatal("changed DLP evidence disclosed a protected point", kind, denied.Code, denied.Body.String())
		}
		p.scan(t, "changed DLP disclosure", denied.Body.Bytes())
	}
}

func TestHistoricalConversationDLPFilterCatalogContractAndBoundedPointPlans(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 1, false)
	ctx := context.Background()
	_, matched := historicalConversationFilterDecisions()
	if _, err := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET decisions=$2 WHERE organization_id=$1`, p.org, matched); err != nil {
		t.Fatal(err)
	}
	for _, ddl := range []string{
		`ALTER FUNCTION public.historical_conversation_dlp_match(uuid,uuid,uuid,timestamptz,text,jsonb) SECURITY INVOKER`,
		`GRANT EXECUTE ON FUNCTION public.historical_conversation_dlp_match(uuid,uuid,uuid,timestamptz,text,jsonb) TO PUBLIC`,
		`ALTER FUNCTION public.historical_conversation_dlp_match(uuid,uuid,uuid,timestamptz,text,jsonb) SET search_path=public`,
	} {
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, ddl); err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal(err)
		}
		if err = requireHistoricalConversationDLPMatch(ctx, tx, p.a.config.RuntimeRole); err == nil {
			rollbackReadmodelWork(tx)
			t.Fatal("weakened DLP entry admitted", ddl)
		}
		rollbackReadmodelWork(tx)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity)
 SELECT $1,$2,lpad(to_hex(90000+n),32,'0')::uuid,$3,'prompt','synthetic.invalid','synthetic','browser','observed',1,1,'normal'
 FROM generate_series(1,10000)n`, p.org, p.device, q.From.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,device_id,event_id,event_occurred_at,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at)
 SELECT $1,lpad(to_hex(100000+n),32,'0')::uuid,$2,lpad(to_hex(90000+n),32,'0')::uuid,$3,$4,'browser',repeat('c',64),'observe','observed',$5,clock_timestamp()+interval '1 day'
 FROM generate_series(1,10000)n`, p.org, p.device, q.From.Add(3*time.Hour), q.From.Add(4*time.Hour), matched); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `ANALYZE public.dlp_decisions; ANALYZE public.dlp_event_links`); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var snapshot string
	if err = tx.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	var found bool
	if err = tx.QueryRow(ctx, `SELECT public.historical_conversation_dlp_match($1,$2,'00000000-0000-0000-0000-000000000001',$3,$4,$5)`, p.org, p.device, q.From.Add(time.Hour), snapshot, (&historicalConversationFilters{DLPRule: "synthetic-a"}).dlpWire()).Scan(&found); err != nil || !found {
		t.Fatal("bounded point failed", found, err)
	}
	// SPI may release relation pins before this caller can inspect pg_locks.
	// Explain the exact embedded statements under the function's required
	// custom-plan setting instead of inferring a nested plan from later locks.
	definition := historicalConversationDLPMatchDefinition()
	point := strings.Split(definition, "$point$")
	if len(point) != 3 {
		t.Fatal("point statement missing from the installed definition")
	}
	links := regexp.MustCompile(`(?s)FROM \((SELECT id,occurred_at FROM public[.]dlp_event_links.*?LIMIT 129)\) k;`).FindStringSubmatch(definition)
	if len(links) != 2 {
		t.Fatal("link statement missing from the installed definition")
	}
	linkSQL := strings.NewReplacer("=tenant", "=$1", "=device_key", "=$2", "=event_key", "=$3", "=event_at", "=$4").Replace(links[1])
	explain := func(session pgx.Tx, sql, prefix string, args ...any) {
		t.Helper()
		if _, e := session.Exec(ctx, `SET LOCAL plan_cache_mode=force_custom_plan`); e != nil {
			t.Fatal(e)
		}
		var wire []byte
		if e := session.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) `+sql, args...).Scan(&wire); e != nil {
			t.Fatal(e)
		}
		var plans []struct{ Plan map[string]any }
		if json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
			t.Fatal("invalid point plan")
		}
		relations := map[string]bool{}
		var scanned float64
		indexed := false
		var walk func(map[string]any)
		walk = func(n map[string]any) {
			name, _ := n["Relation Name"].(string)
			if strings.HasPrefix(name, prefix) {
				relations[name] = true
				rows, _ := n["Actual Rows"].(float64)
				removed, _ := n["Rows Removed by Filter"].(float64)
				loops, _ := n["Actual Loops"].(float64)
				scanned += (rows + removed) * loops
				kind, _ := n["Node Type"].(string)
				condition, _ := n["Index Cond"].(string)
				indexed = indexed || ((kind == "Index Scan" || kind == "Index Only Scan") && strings.Contains(condition, "organization_id"))
			}
			for _, child := range historicalPlanChildren(n) {
				walk(child)
			}
		}
		walk(plans[0].Plan)
		if len(relations) != 1 || scanned != 1 || !indexed {
			t.Fatal("DLP point scanned unrelated facts or partitions", prefix, len(relations), scanned, indexed, string(wire))
		}
		t.Logf("conversation_dlp_filter_point source=%s rows=1 partitions=1 indexed=true unrelated_links=10000", prefix)
	}
	first := "00000000-0000-0000-0000-000000000001"
	explain(tx, point[1], "dlp_decisions_", p.org, historicalTestID(79001), q.From.Add(2*time.Hour), p.device, first, q.From.Add(time.Hour), (&historicalConversationFilters{DLPRule: "synthetic-a"}).dlpWire())
	admin, e := p.admin.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	explain(admin, linkSQL, "dlp_event_links_", p.org, p.device, first, q.From.Add(time.Hour))
	rollbackReadmodelWork(admin)
	_, err = tx.Exec(ctx, `SELECT id FROM public.dlp_event_links LIMIT 1`)
	var denied *pgconn.PgError
	if !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatal("runtime private link-table boundary changed", err)
	}
}

func TestHistoricalConversationDLPFilterMissingReceiptAndCompressedShapeRefuseTerminally(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 1, false)
	ctx := context.Background()
	_, matched := historicalConversationFilterDecisions()
	var snapshot string
	if err := p.admin.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	call := func(code, constraint string, status int) {
		t.Helper()
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		var bit bool
		err = tx.QueryRow(ctx, `SELECT public.historical_conversation_dlp_match($1,$2,'00000000-0000-0000-0000-000000000001',$3,$4,$5)`, p.org, p.device, q.From.Add(time.Hour), snapshot, (&historicalConversationFilters{DLPRule: "synthetic-a"}).dlpWire()).Scan(&bit)
		rollbackReadmodelWork(tx)
		var refused *pgconn.PgError
		if !errors.As(err, &refused) || refused.Code != code || refused.ConstraintName != constraint || !historicalExecutionTerminal(err) {
			t.Fatal("corrupt or overfull evidence was accepted or will retry forever", err)
		}
		var response apiError
		if !errors.As(historicalHTTPError(err), &response) || response.status != status {
			t.Fatal("evidence refusal leaked a database boundary", err, response)
		}
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.dlp_registry SET occurred_at=occurred_at+interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	call("55000", "milvago_history_dlp_receipt", 409)
	if _, err := p.admin.Exec(ctx, `UPDATE public.dlp_registry SET occurred_at=occurred_at-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	var decisions []DLPDecision
	if err := json.Unmarshal(matched, &decisions); err != nil {
		t.Fatal(err)
	}
	for _, wide := range []bool{false, true} {
		rows := make([]DLPDecision, 129)
		for i := range rows {
			rows[i] = decisions[0]
		}
		if wide {
			rows = rows[:1]
			rows[0].RuleName = strings.Repeat("x", 140000)
		}
		wire, err := json.Marshal(rows)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET decisions=$2 WHERE organization_id=$1`, p.org, wire); err != nil {
			t.Fatal(err)
		}
		call("54000", "milvago_history_dlp_shape_limit", 503)
	}
}
