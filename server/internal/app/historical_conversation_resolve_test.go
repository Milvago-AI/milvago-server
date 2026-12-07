package app

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestHistoricalConversationResolveKeyPrecedenceAndAttachmentScopes(t *testing.T) {
	f := historicalConversationFact{ID: historicalTestID(52000), Device: historicalTestID(52001), Kind: "prompt", Source: "browser", Tool: "synthetic", Provider: "synthetic.invalid", Characters: 0}
	scope := historicalConversationScope{f.Device, f.Source, f.Tool, f.Provider}
	link := historicalConversationLink{Scope: scope, Correlation: "synthetic-correlation", Conversation: "mapped", PositivePrompt: true}
	key, attachment, err := normalizeHistoricalConversationFact(f, nil)
	if err != nil || key != "event:"+f.ID || attachment {
		t.Fatal("uncorrelated event", key, attachment, err)
	}
	f.Conversation = "direct"
	key, attachment, err = normalizeHistoricalConversationFact(f, nil)
	if err != nil || key != "conv:direct" || attachment {
		t.Fatal("direct conversation", key, attachment, err)
	}
	f.Correlation = link.Correlation
	key, attachment, err = normalizeHistoricalConversationFact(f, &link)
	if err != nil || key != "conv:direct" || !attachment {
		t.Fatal("direct key precedence or attachment", key, attachment, err)
	}
	f.Conversation = ""
	key, attachment, err = normalizeHistoricalConversationFact(f, &link)
	if err != nil || key != "conv:mapped" || !attachment {
		t.Fatal("correlation mapping", key, attachment, err)
	}
	link.Conversation = ""
	link.PositivePrompt = false
	key, attachment, err = normalizeHistoricalConversationFact(f, &link)
	if err != nil || key != "corr:synthetic-correlation" || attachment {
		t.Fatal("unmapped correlation", key, attachment, err)
	}
	link.PositivePrompt = true
	f.Kind = "response"
	_, attachment, err = normalizeHistoricalConversationFact(f, &link)
	if err != nil || attachment {
		t.Fatal("response suppressed as an attachment")
	}
	f.Kind = "prompt"
	f.Characters = 1
	_, attachment, err = normalizeHistoricalConversationFact(f, &link)
	if err != nil || attachment {
		t.Fatal("positive prompt suppressed")
	}
	for _, change := range []func(*historicalConversationLink){
		func(v *historicalConversationLink) { v.Scope.Device = historicalTestID(52002) },
		func(v *historicalConversationLink) { v.Scope.Source = "native" },
		func(v *historicalConversationLink) { v.Scope.Tool = "another" },
		func(v *historicalConversationLink) { v.Scope.Provider = "other.invalid" },
		func(v *historicalConversationLink) { v.Correlation = "another" },
	} {
		bad := link
		change(&bad)
		if _, _, err = normalizeHistoricalConversationFact(f, &bad); err == nil {
			t.Fatal("foreign correlation admitted")
		}
	}
	if _, _, err = normalizeHistoricalConversationFact(f, nil); err == nil {
		t.Fatal("missing required correlation admitted")
	}
}

func TestHistoricalConversationResolveCompletedSnapshotAndMissingEvidence(t *testing.T) {
	p, store, _, claimed := historicalLinkFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	root := bytes.Repeat([]byte{71}, 32)
	job := contextStageJob(t, store, claimed, p.a.config.RuntimeRole)
	tx, err := store.beginAuthorizedFrame(ctx, claimed, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = resolveHistoricalConversationFacts(ctx, tx, job, time.Now(), root, nil); err == nil {
		t.Fatal("incomplete links accepted")
	}
	rollbackReadmodelWork(tx)
	done := false
	for range 16 {
		w, e := store.advanceHistoricalConversationLinks(ctx, claimed, p.a.config.RuntimeRole, ring)
		if e != nil {
			t.Fatal(e)
		}
		if w.ScanComplete {
			done = true
			break
		}
	}
	if !done {
		t.Fatal("links unfinished")
	}
	job = contextStageJob(t, store, claimed, p.a.config.RuntimeRole)
	var after historicalConversationFactTokens
	seen := map[string]bool{}
	var main historicalConversationFact
	for range 8 {
		tx, err = store.beginAuthorizedFrame(ctx, claimed, p.a.config.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		facts, next, e := historicalConversationContextParts(ctx, tx, job, time.Now(), root, after)
		if e != nil {
			t.Fatal(e)
		}
		resolved, e := resolveHistoricalConversationFacts(ctx, tx, job, time.Now(), root, facts)
		rollbackReadmodelWork(tx)
		if e != nil || len(resolved) != len(facts) {
			t.Fatal("resolve frame", e, len(resolved), len(facts))
		}
		for i, v := range resolved {
			if v.Fact != facts[i] || v.ScopeToken == ([32]byte{}) || v.AttachmentOnly || seen[v.Fact.ID] {
				t.Fatal("changed, duplicate or incorrectly suppressed fact")
			}
			seen[v.Fact.ID] = true
			if v.Fact.Tool == "synthetic" {
				want := "conv:a-before"
				if v.Fact.Conversation != "" {
					want = "conv:" + v.Fact.Conversation
				}
				if v.InitialKey != want {
					t.Fatal("wrong snapshot mapping", v.InitialKey, want)
				}
				main = v.Fact
			} else if v.InitialKey != "conv:"+v.Fact.Conversation {
				t.Fatal("foreign scope changed")
			}
		}
		after = next
		if len(facts) < 128 {
			break
		}
	}
	if len(seen) != 411 || seen[historicalTestID(51002)] {
		t.Fatal("unexpected resolved population", len(seen))
	}
	key, err := historicalConversationLinkRoot(time.Now(), root, job.Scope)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	v := historicalConversationLink{Scope: historicalConversationScope{main.Device, main.Source, main.Tool, main.Provider}, Correlation: main.Correlation}
	tokens, err := historicalConversationLinkTokens(key, v)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.historical_conversation_links SET checkpoint_index=$5 WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, job.Scope.Job, tokens.Scope[:], tokens.Event[:], job.Checkpoint+1); err != nil {
		t.Fatal(err)
	}
	tx, err = store.beginAuthorizedFrame(ctx, claimed, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	if got, e := resolveHistoricalConversationFacts(ctx, tx, job, time.Now(), root, []historicalConversationFact{main}); e == nil || len(got) != 0 {
		t.Fatal("future checkpoint exposed")
	}
	rollbackReadmodelWork(tx)
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.historical_conversation_links WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, job.Scope.Job, tokens.Scope[:], tokens.Event[:]); err != nil {
		t.Fatal(err)
	}
	tx, err = store.beginAuthorizedFrame(ctx, claimed, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if got, e := resolveHistoricalConversationFacts(ctx, tx, job, time.Now(), root, []historicalConversationFact{main}); e == nil || len(got) != 0 {
		t.Fatal("missing link exposed a guessed result")
	}
	if _, e := resolveHistoricalConversationFacts(ctx, tx, job, time.Now(), root, make([]historicalConversationFact, 129)); e == nil {
		t.Fatal("unbounded resolver frame")
	}
}
