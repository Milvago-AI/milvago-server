package app

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func historicalCountsFixture(t *testing.T, beforeAdmission ...func(*projectionFixture, historicalQuery)) (*projectionFixture, *historicalJobStore, historicalQuery, historicalJob) {
	t.Helper()
	ctx := context.Background()
	p, s, q := historicalEventWorkerFixture(t)
	q.Family = "conversations"
	if _, e := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=7 WHERE organization_id=$1`, p.org); e != nil {
		t.Fatal(e)
	}
	for _, init := range []func(context.Context, *pgxpool.Pool, string) error{initializeHistoricalConversationFacts, initializeHistoricalConversationContextFacts, initializeHistoricalConversationLinks, initializeHistoricalConversationRawGroups, initializeHistoricalConversationCounts} {
		if e := init(ctx, p.admin, p.a.config.RuntimeRole); e != nil {
			t.Fatal(e)
		}
	}
	historicalEventWorkerSeed(t, p, q, 130)
	if _, e := p.admin.Exec(ctx, `UPDATE public.shadow_events SET conversation_id='counts-thread',correlation_id='counts-link',model='model-one',effort='low',session='signed_in',
 action=CASE id WHEN '00000000-0000-0000-0000-000000000001' THEN 'blocked' WHEN '00000000-0000-0000-0000-000000000002' THEN 'redirected' ELSE 'observed' END WHERE organization_id=$1`, p.org); e != nil {
		t.Fatal(e)
	}
	for _, row := range []struct {
		id                                  int
		at                                  time.Time
		kind, model, effort, session, files string
		characters                          int
	}{
		{55000, q.From.Add(-time.Hour), "prompt", "outside-model", "medium", "signed_in", "[]", 1},
		{55001, q.From.Add(61 * time.Minute), "response", "model-two", "high", "signed_out", "[]", 1},
		{55002, q.From.Add(2 * time.Hour), "navigation", "", "", "", "[]", 0},
		{55003, q.From.Add(30 * time.Minute), "prompt", "", "", "", "[\"SYNTHETIC_PRIVATE_FILE\"]", 0},
	} {
		if _, e := p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,conversation_id,correlation_id,model,effort,session,files)
 VALUES($1,$2,$3,$4,$5,'synthetic.invalid','synthetic','browser','observed',1,$6,'unknown','counts-thread','counts-link',$7,$8,$9,$10::jsonb)`, p.org, p.device, historicalTestID(row.id), row.at, row.kind, row.characters, row.model, row.effort, row.session, row.files); e != nil {
			t.Fatal(e)
		}
	}
	for _, hook := range beforeAdmission {
		hook(p, q)
	}
	historicalAuditPrepare(t, p, q)
	job, e := s.claim(ctx, p.org, historicalTestID(55004))
	if e != nil {
		t.Fatal(e)
	}
	ring := historicalAuditWorkerRing(t)
	for _, advance := range []func(context.Context, historicalJob, string, *historicalKeyRing) (historicalConversationScanWork, error){s.advanceHistoricalConversationScan, s.advanceHistoricalConversationContext, s.advanceHistoricalConversationLinks, s.advanceHistoricalConversationRawGroups} {
		done := false
		for range 40 {
			w, e := advance(ctx, job, p.a.config.RuntimeRole, ring)
			if e != nil {
				t.Fatal(e)
			}
			if w.ScanComplete {
				done = true
				break
			}
		}
		if !done {
			t.Fatal("counts prerequisite incomplete")
		}
	}
	return p, s, q, job
}

func TestHistoricalConversationCountsFoldIsOrderIndependentAndDefensive(t *testing.T) {
	now, root, scope := historicalArtifactFixture()
	scope.Purpose = "request"
	scope.Index = 0
	q := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now}
	base := historicalConversationFact{Device: historicalTestID(55100), At: q.From.Add(time.Minute), ID: historicalTestID(55101), Kind: "prompt", Source: "browser", Tool: "synthetic", Provider: "synthetic.invalid", Conversation: "counts", Model: "model-one", Effort: "low", Session: "signed_in", Characters: 1, Action: "blocked"}
	groupKey, e := historicalConversationRawGroupRoot(now, root, scope)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(groupKey)
	tokens, e := historicalConversationRawGroupAddress(groupKey, historicalConversationScope{base.Device, base.Source, base.Tool, base.Provider}, "conv:counts")
	if e != nil {
		t.Fatal(e)
	}
	facts := []historicalConversationResolvedFact{{Fact: base, InitialKey: "conv:counts"}}
	b := base
	b.ID = historicalTestID(55102)
	b.At = b.At.Add(time.Minute)
	b.Kind = "response"
	b.Action = "observed"
	b.Model = "model-two"
	b.Effort = "high"
	b.Session = "signed_out"
	facts = append(facts, historicalConversationResolvedFact{Fact: b, InitialKey: "conv:counts"})
	b.ID = historicalTestID(55103)
	b.At = b.At.Add(time.Minute)
	b.Kind = "navigation"
	b.Model = ""
	b.Effort = ""
	b.Session = ""
	facts = append(facts, historicalConversationResolvedFact{Fact: b, InitialKey: "conv:counts"})
	b.ID = historicalTestID(55104)
	b.At = q.From
	b.Kind = "prompt"
	b.HasAttachment = true
	facts = append(facts, historicalConversationResolvedFact{Fact: b, InitialKey: "conv:counts", AttachmentOnly: true})
	parts := make([]historicalConversationCounts, len(facts))
	for i, f := range facts {
		parts[i] = historicalConversationCountsFromFact(f, tokens.Scope)
	}
	fold := func(order []int) historicalConversationCounts {
		v := parts[order[0]]
		for _, i := range order[1:] {
			var err error
			v, err = mergeHistoricalConversationCounts(v, parts[i], q)
			if err != nil {
				t.Fatal(err)
			}
		}
		return v
	}
	a := fold([]int{0, 1, 2, 3})
	bcount := fold([]int{3, 2, 1, 0})
	aw, _ := json.Marshal(a)
	bw, _ := json.Marshal(bcount)
	if !bytes.Equal(aw, bw) || a.Members != 4 || a.Counted != 3 || a.Prompts != 1 || a.Responses != 1 || a.Navigations != 1 || !a.HasAttachment || a.First.ID != base.ID || a.Last.ID != historicalTestID(55103) || a.Model.Value != "model-two" || a.Effort.Value != "high" || a.Session.Value != "signed_out" {
		t.Fatal("counter fold changed results", string(aw))
	}
	before := a.First.ID
	parts[0].First.ID = historicalTestID(55999)
	if a.First.ID != before {
		t.Fatal("merged output aliases its input")
	}
	_, wire, e := sealHistoricalConversationCounts(now, root, scope, q, 1, a)
	if e != nil {
		t.Fatal(e)
	}
	got, e := openHistoricalConversationCounts(now, root, scope, q, tokens, 1, wire)
	if e != nil {
		t.Fatal(e)
	}
	gw, _ := json.Marshal(got)
	if !bytes.Equal(gw, aw) {
		t.Fatal("counter cipher changed data")
	}
	if _, e = openHistoricalConversationCounts(now, root, scope, q, tokens, 2, wire); e == nil {
		t.Fatal("counter checkpoint substitution")
	}
	overflow := a
	overflow.Members = math.MaxInt64
	if _, e = mergeHistoricalConversationCounts(overflow, a, q); e == nil {
		t.Fatal("counter overflow accepted")
	}
	contradiction := a
	contradiction.Model.Value = "conflicting-model"
	if _, e = mergeHistoricalConversationCounts(a, contradiction, q); e == nil {
		t.Fatal("conflicting label witness accepted")
	}
}

func TestHistoricalConversationCountsPersistSelectedOnlyAndResume(t *testing.T) {
	p, s, q, claimed := historicalCountsFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	done, replaced := false, false
	scanned := 0
	for range 8 {
		w, e := s.advanceHistoricalConversationCounts(ctx, claimed, p.a.config.RuntimeRole, ring)
		if e != nil || w.Scanned > 128 || w.Stored > 128 {
			t.Fatal(w, e)
		}
		scanned += w.Scanned
		if !replaced {
			if _, e = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); e != nil {
				t.Fatal(e)
			}
			next, e := s.claim(ctx, p.org, historicalTestID(55005))
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.advanceHistoricalConversationCounts(ctx, claimed, p.a.config.RuntimeRole, ring); e == nil {
				t.Fatal("old count lease accepted")
			}
			claimed = next
			replaced = true
		}
		if w.ScanComplete {
			done = true
			break
		}
	}
	if !done || scanned != 133 {
		t.Fatal("selected facts not counted exactly once", scanned)
	}
	job := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if job.Pages != 0 || job.State != "running" {
		t.Fatal("private counters published")
	}
	tx, e := s.begin(ctx, p.org)
	if e != nil {
		t.Fatal(e)
	}
	defer rollbackReadmodelWork(tx)
	var a, b, wire []byte
	var n uint32
	if e = tx.QueryRow(ctx, `SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_counts WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job).Scan(&a, &b, &n, &wire); e != nil {
		t.Fatal(e)
	}
	if n > job.Checkpoint {
		t.Fatal("uncommitted counts")
	}
	v, e := openHistoricalConversationCounts(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q, historicalConversationFactTokens{[32]byte(a), [32]byte(b)}, n, wire)
	if e != nil {
		t.Fatal(e)
	}
	if v.Members != 133 || v.Counted != 132 || v.Prompts != 130 || v.Responses != 1 || v.Navigations != 1 || v.Blocked != 1 || v.Redirected != 1 || !v.HasAttachment || !v.First.At.Equal(q.From.Add(time.Hour)) || !v.Last.At.Equal(q.From.Add(2*time.Hour)) || v.Last.ID != historicalTestID(55002) || v.Model.Value != "model-two" || v.Effort.Value != "high" || v.Session.Value != "signed_out" {
		t.Fatal("selected counters or last nonempty metadata incorrect", v)
	}
	rollbackReadmodelWork(tx)
	var used int64
	if e = p.admin.QueryRow(ctx, `SELECT (SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_context_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_links WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_raw_groups WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_counts WHERE organization_id=$1 AND job_id=$2)`, p.org, job.Scope.Job).Scan(&used); e != nil {
		t.Fatal(e)
	}
	if job.Used != used+int64(len(job.Request)+len(job.Cursor)) {
		t.Fatal("counter quota not exact")
	}
	if w, e := s.advanceHistoricalConversationCounts(ctx, claimed, p.a.config.RuntimeRole, ring); e != nil || !w.ScanComplete || w.Scanned != 0 {
		t.Fatal("counts replay", w, e)
	}
	previous := 270
	collected := false
	for range 32 {
		ended, e := s.cleanup(ctx, p.org, job.Scope.Job, job.Scope.Actor, true)
		if e != nil {
			t.Fatal(e)
		}
		var count int
		if e = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT count(*) FROM public.historical_conversation_context_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT count(*) FROM public.historical_conversation_links WHERE organization_id=$1 AND job_id=$2)+(SELECT count(*) FROM public.historical_conversation_raw_groups WHERE organization_id=$1 AND job_id=$2)+(SELECT count(*) FROM public.historical_conversation_counts WHERE organization_id=$1 AND job_id=$2)`, p.org, job.Scope.Job).Scan(&count); e != nil {
			t.Fatal(e)
		}
		if previous-count > 32 || ended && count != 0 {
			t.Fatal("unbounded counter cleanup", previous, count)
		}
		previous = count
		if ended {
			collected = true
			break
		}
	}
	if !collected {
		t.Fatal("counter cleanup unfinished")
	}
	if jobs, _ := historicalBudget(t, s, p.org); jobs != 0 {
		t.Fatal("counter reservation leaked")
	}
}

func TestHistoricalConversationCountsQuotaAndAuthority(t *testing.T) {
	p, s, _, claimed := historicalCountsFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if _, e := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=used_bytes WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); e != nil {
		t.Fatal(e)
	}
	if _, e := s.advanceHistoricalConversationCounts(ctx, claimed, p.a.config.RuntimeRole, ring); e != errHistoricalJobQuota {
		t.Fatal("counter quota not refused", e)
	}
	after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if before.Checkpoint != after.Checkpoint || before.Used != after.Used || !bytes.Equal(before.Cursor, after.Cursor) {
		t.Fatal("counter quota changed checkpoint")
	}
	var count int
	if e := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_counts WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job).Scan(&count); e != nil || count != 0 {
		t.Fatal("partial counters after quota", count, e)
	}
	if _, e := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job, before.Reserved); e != nil {
		t.Fatal(e)
	}
	if w, e := s.advanceHistoricalConversationCounts(ctx, claimed, p.a.config.RuntimeRole, ring); e != nil || w.Scanned != 128 {
		t.Fatal("counter retry", w, e)
	}
	api, e := tenantTx(ctx, p.a.db, p.org)
	if e != nil {
		t.Fatal(e)
	}
	e = requireHistoricalErasureInvalidation(ctx, api)
	rollbackReadmodelWork(api)
	if e != nil {
		t.Fatal("intact counters failed erasure", e)
	}
	api, e = tenantTx(ctx, p.a.db, p.org)
	if e != nil {
		t.Fatal(e)
	}
	e = api.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_counts`).Scan(&count)
	rollbackReadmodelWork(api)
	if e == nil {
		t.Fatal("API read raw counters")
	}
	if _, e = p.admin.Exec(ctx, `GRANT SELECT ON public.historical_conversation_counts TO `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); e != nil {
		t.Fatal(e)
	}
	if e = initializeHistoricalConversationCounts(ctx, p.admin, p.a.config.RuntimeRole); e == nil {
		t.Fatal("exposed counters initialized")
	}
	if _, e = s.advanceHistoricalConversationCounts(ctx, claimed, p.a.config.RuntimeRole, ring); e == nil {
		t.Fatal("exposed counters used")
	}
	api, e = tenantTx(ctx, p.a.db, p.org)
	if e != nil {
		t.Fatal(e)
	}
	defer rollbackReadmodelWork(api)
	if e = requireHistoricalErasureInvalidation(ctx, api); e == nil {
		t.Fatal("exposed counters erased without refusal")
	}
}

func TestHistoricalConversationCountsMissingRawGroupCannotPublish(t *testing.T) {
	p, s, _, claimed := historicalCountsFixture(t)
	ctx := context.Background()
	before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if _, e := p.admin.Exec(ctx, `DELETE FROM public.historical_conversation_raw_groups WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); e != nil {
		t.Fatal(e)
	}
	if _, e := s.advanceHistoricalConversationCounts(ctx, claimed, p.a.config.RuntimeRole, historicalAuditWorkerRing(t)); e == nil {
		t.Fatal("missing group accepted")
	}
	after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if before.Checkpoint != after.Checkpoint || before.Used != after.Used || !bytes.Equal(before.Cursor, after.Cursor) {
		t.Fatal("missing group changed progress")
	}
}
