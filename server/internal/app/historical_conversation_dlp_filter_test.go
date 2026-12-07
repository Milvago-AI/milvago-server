package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func historicalConversationFilterDecisions() ([]byte, []byte) {
	a := DLPDecision{RuleID: "synthetic-a", RuleRevision: 1, RuleName: "Synthetic A", Mode: "active", Condition: "true", Scope: "true", Consequence: "observe", Outcome: "observed", Occurrences: 1}
	b := a
	b.RuleID = "synthetic-b"
	b.RuleName = "Synthetic B"
	b.Mode = "simulation"
	b.Consequence = "block"
	b.Outcome = "simulated"
	split, _ := json.Marshal([]DLPDecision{a, b})
	a.Consequence = "block"
	matched, _ := json.Marshal([]DLPDecision{a})
	return split, matched
}

func TestHistoricalConversationDLPFilterTypedCanonicalAndSameScalarRules(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	base := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now}
	encode := func(q historicalQuery) []byte { wire, _ := json.Marshal(q); return wire }
	for _, f := range []*historicalConversationFilters{
		{DLPRule: "synthetic-a", DLPMode: "active", DLPConsequence: "block", DLPOutcome: "observed"},
		{DLPRule: "^SYNTHETIC-[ab]$", DLPOutcome: "^OBSERVED$", Regex: []string{"dlp_rule", "dlp_outcome"}},
	} {
		q := base
		q.Filters.Conversation = f
		parsed, wire, err := parseHistoricalQuery(encode(q), now)
		if err != nil || !parsed.Filters.Conversation.hasDLP() {
			t.Fatal("typed DLP selection rejected", err)
		}
		_, again, err := parseHistoricalQuery(wire, now)
		if err != nil || string(wire) != string(again) {
			t.Fatal("DLP canonical request changed", err)
		}
	}
	for _, f := range []*historicalConversationFilters{
		{DLPRule: "data:image/png"}, {DLPMode: "image"}, {DLPConsequence: "select *"}, {DLPOutcome: "made-up"},
		{DLPRule: strings.Repeat("x", 101)}, {DLPMode: "ACTIVE"}, {DLPOutcome: "observed\n"},
		{DLPRule: "(?=x)", Regex: []string{"dlp_rule"}}, {Regex: []string{"dlp_rule"}},
		{DLPRule: "x", Regex: []string{"dlp_rule", "dlp_rule"}},
	} {
		q := base
		q.Filters.Conversation = f
		if _, _, err := parseHistoricalQuery(encode(q), now); err == nil {
			t.Fatal("invalid DLP criteria accepted", f)
		}
	}
	for _, value := range []string{`{"dlp_rule":null}`, `{"dlp_rule":["synthetic-a"]}`, `{"DLP_rule":"synthetic-a"}`, `{"dlp_rule":"x","dlp_rule":"y"}`} {
		raw := strings.Replace(string(encode(base)), `"filters":{}`, `"filters":{"conversation":`+value+`}`, 1)
		if _, _, err := parseHistoricalQuery([]byte(raw), now); err == nil {
			t.Fatal("ambiguous scalar accepted", value)
		}
	}
}

func TestHistoricalConversationDLPFilterOneDecisionSnapshotExpiryAndPrivateScope(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 3, false)
	ctx := context.Background()
	split, matched := historicalConversationFilterDecisions()
	if _, err := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET decisions=$2 WHERE organization_id=$1`, p.org, split); err != nil {
		t.Fatal(err)
	}
	var snapshot string
	if err := p.admin.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	check := func(event string, filters *historicalConversationFilters, snap string, want bool) {
		t.Helper()
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		var got bool
		err = tx.QueryRow(ctx, `SELECT public.historical_conversation_dlp_match($1,$2,$3,$4,$5,$6)`, p.org, p.device, event, q.From.Add(time.Hour), snap, filters.dlpWire()).Scan(&got)
		if err != nil || got != want {
			t.Fatal("DLP predicate changed its same-decision/snapshot semantics", got, want, err)
		}
	}
	first := "00000000-0000-0000-0000-000000000001"
	second := "00000000-0000-0000-0000-000000000002"
	check(first, &historicalConversationFilters{DLPRule: "synthetic-a", DLPConsequence: "block"}, snapshot, false)
	check(first, &historicalConversationFilters{DLPRule: "synthetic-b", DLPMode: "simulation", DLPConsequence: "block", DLPOutcome: "simulated"}, snapshot, true)
	check(first, &historicalConversationFilters{DLPRule: "^SYNTHETIC-[B]$", DLPConsequence: "^BL[O]CK$", Regex: []string{"dlp_rule", "dlp_consequence"}}, snapshot, true)
	check(first, &historicalConversationFilters{DLPRule: "synthetic-b", DLPOutcome: "observed"}, snapshot, false)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,device_id,event_id,event_occurred_at,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at)
 VALUES($1,$2,$3,$4,$5,$6,'browser',repeat('c',64),'observe','observed',$7,clock_timestamp()+interval '1 day')`, p.org, historicalTestID(82001), p.device, second, q.From.Add(time.Hour), q.From.Add(2*time.Hour), matched); err != nil {
		t.Fatal(err)
	}
	f := &historicalConversationFilters{DLPRule: "synthetic-a", DLPConsequence: "block"}
	check(second, f, snapshot, false)
	var current string
	if err := p.admin.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&current); err != nil {
		t.Fatal(err)
	}
	check(second, f, current, true)
	if _, err := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET expires_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND id=$2`, p.org, historicalTestID(82001)); err != nil {
		t.Fatal(err)
	}
	check(second, f, current, false)
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	var bit bool
	err = tx.QueryRow(ctx, `SELECT public.historical_conversation_dlp_match($1,$2,$3,$4,$5,$6)`, historicalTestID(82002), p.device, first, q.From.Add(time.Hour), snapshot, f.dlpWire()).Scan(&bit)
	rollbackReadmodelWork(tx)
	var denied *pgconn.PgError
	if !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatal("foreign organization reached the definer", err)
	}
}

func TestHistoricalConversationDLPFilterOverflowRefusesInsteadOfTruncating(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 1, false)
	ctx := context.Background()
	_, matched := historicalConversationFilterDecisions()
	if _, err := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET decisions=$2 WHERE organization_id=$1`, p.org, matched); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy)
 SELECT $1,encode(sha256(convert_to('synthetic-dlp-point-'||n,'UTF8')),'hex'),'{}'::jsonb FROM generate_series(1,128)n`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,device_id,event_id,event_occurred_at,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at)
 SELECT $1,lpad(to_hex(n+82010),32,'0')::uuid,$2,'00000000-0000-0000-0000-000000000001',$3,$4,'browser',
 encode(sha256(convert_to('synthetic-dlp-point-'||n,'UTF8')),'hex'),'observe','observed',$5,clock_timestamp()+interval '1 day' FROM generate_series(1,128)n`, p.org, p.device, q.From.Add(time.Hour), q.From.Add(2*time.Hour), matched); err != nil {
		t.Fatal(err)
	}
	var snapshot string
	if err := p.admin.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	var bit bool
	err = tx.QueryRow(ctx, `SELECT public.historical_conversation_dlp_match($1,$2,'00000000-0000-0000-0000-000000000001',$3,$4,$5)`, p.org, p.device, q.From.Add(time.Hour), snapshot, (&historicalConversationFilters{DLPRule: "synthetic-a"}).dlpWire()).Scan(&bit)
	rollbackReadmodelWork(tx)
	var refused *pgconn.PgError
	if !errors.As(err, &refused) || refused.Code != "54000" || refused.ConstraintName != "milvago_history_dlp_link_limit" || !historicalExecutionTerminal(err) {
		t.Fatal("overfull point was silently truncated or will retry forever", err)
	}
	var response apiError
	if !errors.As(historicalHTTPError(err), &response) || response.status != 503 {
		t.Fatal("point refusal lost its safe public boundary", fmt.Sprint(response), err)
	}
}
