package app

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestHistoricalConversationMembershipReadsOnlySelectedEvents(t *testing.T) {
	p, s, q, claimed := historicalCountsFixture(t)
	ctx := context.Background()
	root := bytes.Repeat([]byte{71}, 32)
	job := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	selected := historicalEventLocator{ID: "00000000-0000-0000-0000-000000000001", Device: p.device, At: q.From.Add(time.Hour)}
	outside := historicalEventLocator{ID: historicalTestID(55000), Device: p.device, At: q.From.Add(-time.Hour)}
	foreign := selected
	foreign.Device = historicalTestID(56000)
	tx, e := s.beginAuthorizedFrame(ctx, claimed, p.a.config.RuntimeRole)
	if e != nil {
		t.Fatal(e)
	}
	defer rollbackReadmodelWork(tx)
	got, e := historicalConversationSelectedEvents(ctx, tx, job, root, []historicalEventLocator{selected, selected, outside, foreign})
	if e != nil || len(got) != 1 {
		t.Fatal("selected membership lost exact scope", len(got), e)
	}
	token, e := historicalConversationEventToken(time.Now(), root, job.Scope, selected)
	if e != nil {
		t.Fatal(e)
	}
	v, ok := got[token]
	if !ok || v.Fact.ID != selected.ID || !v.Fact.At.Equal(selected.At) || v.Fact.Device != selected.Device || v.Fact.Model != "model-one" {
		t.Fatal("wrong selected fact")
	}
	all, e := historicalConversationTokens(time.Now(), root, job.Scope, v.Fact)
	if e != nil || all.Event != token || all != v.Tokens {
		t.Fatal("standalone event token changed existing index")
	}
	if _, e = historicalConversationSelectedEvents(ctx, tx, job, root, make([]historicalEventLocator, 129)); e == nil {
		t.Fatal("unbounded membership accepted")
	}
	if _, e = historicalConversationSelectedEvents(ctx, tx, job, root, []historicalEventLocator{{ID: "invalid", Device: p.device, At: selected.At}}); e == nil {
		t.Fatal("invalid locator accepted")
	}
}

func TestHistoricalConversationMembershipUpgradePreservesDataAndRejectsWeakIndex(t *testing.T) {
	p, s, _, claimed := historicalCountsFixture(t)
	ctx := context.Background()
	var before int
	if e := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job).Scan(&before); e != nil {
		t.Fatal(e)
	}
	if _, e := p.admin.Exec(ctx, `DROP INDEX public.historical_conversation_facts_event`); e != nil {
		t.Fatal(e)
	}
	if tx, e := s.begin(ctx, p.org); e == nil {
		rollbackReadmodelWork(tx)
		t.Fatal("worker accepted missing membership index")
	}
	for range 2 {
		if e := initializeHistoricalConversationFacts(ctx, p.admin, p.a.config.RuntimeRole); e != nil {
			t.Fatal("valid prior schema failed index upgrade", e)
		}
	}
	var after int
	if e := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job).Scan(&after); e != nil || after != before {
		t.Fatal("upgrade changed selected facts", before, after, e)
	}
	tx, e := s.begin(ctx, p.org)
	if e != nil {
		t.Fatal(e)
	}
	rollbackReadmodelWork(tx)
	if _, e = p.admin.Exec(ctx, `DROP INDEX public.historical_conversation_facts_event; CREATE INDEX historical_conversation_facts_event ON public.historical_conversation_facts(organization_id,job_id,event_token) INCLUDE(scope_token)`); e != nil {
		t.Fatal(e)
	}
	if e = initializeHistoricalConversationFacts(ctx, p.admin, p.a.config.RuntimeRole); e == nil {
		t.Fatal("initializer silently repaired weakened membership index")
	}
	if tx, e = s.begin(ctx, p.org); e == nil {
		rollbackReadmodelWork(tx)
		t.Fatal("worker accepted nonunique membership index")
	}
}
