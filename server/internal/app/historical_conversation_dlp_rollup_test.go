package app

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func historicalDLPRollupFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery, historicalJob) {
	t.Helper()
	p, s, q, job := historicalDLPEventFixture(t)
	for range 8 {
		w, e := s.advanceHistoricalConversationDLP(context.Background(), job, p.a.config.RuntimeRole, historicalAuditWorkerRing(t))
		if e != nil {
			t.Fatal(e)
		}
		if w.ScanComplete {
			return p, s, q, job
		}
	}
	t.Fatal("DLP marker stage did not complete")
	return nil, nil, q, job
}

func historicalDLPRollupRead(t *testing.T, p *projectionFixture, s *historicalJobStore, q historicalQuery, claimed historicalJob) historicalConversationCounts {
	t.Helper()
	job := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	var a, b, wire []byte
	var n uint32
	if e := p.admin.QueryRow(context.Background(), `SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_counts WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job).Scan(&a, &b, &n, &wire); e != nil {
		t.Fatal(e)
	}
	if n > job.Checkpoint {
		t.Fatal("uncommitted count")
	}
	v, e := openHistoricalConversationCounts(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q, historicalConversationFactTokens{[32]byte(a), [32]byte(b)}, n, wire)
	if e != nil {
		t.Fatal(e)
	}
	return v
}

func historicalDLPRollupAlterMarker(t *testing.T, p *projectionFixture, s *historicalJobStore, q historicalQuery, claimed historicalJob, id string, mutate func(*historicalConversationDLPEvent)) {
	t.Helper()
	ctx := context.Background()
	job := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	rows, e := p.admin.Query(ctx, `SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_dlp_events WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job)
	if e != nil {
		t.Fatal(e)
	}
	var chosen historicalConversationDLPEvent
	var token historicalConversationFactTokens
	var seq uint32
	var oldlen int
	for rows.Next() {
		var a, b, wire []byte
		var n uint32
		if e = rows.Scan(&a, &b, &n, &wire); e != nil {
			t.Fatal(e)
		}
		k := historicalConversationFactTokens{[32]byte(a), [32]byte(b)}
		v, e := openHistoricalConversationDLPEvent(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q, k, n, wire)
		if e != nil {
			t.Fatal(e)
		}
		if v.Event.ID == id {
			chosen, token, seq, oldlen = v, k, n, len(wire)
		}
	}
	e = rows.Err()
	rows.Close()
	if e != nil || seq == 0 {
		t.Fatal("marker to alter missing", e)
	}
	mutate(&chosen)
	exact, wire, e := sealHistoricalConversationDLPEvent(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q, seq, chosen)
	if e != nil || exact != token {
		t.Fatal("alter marker", e)
	}
	if _, e = p.admin.Exec(ctx, `UPDATE public.historical_conversation_dlp_events SET fact_cipher=$5 WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, job.Scope.Job, token.Scope[:], token.Event[:], wire); e != nil {
		t.Fatal(e)
	}
	if _, e = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET used_bytes=used_bytes+$3 WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job, len(wire)-oldlen); e != nil {
		t.Fatal(e)
	}
}

func TestHistoricalConversationDLPRollupExpiryAndMerge(t *testing.T) {
	now, _, _ := historicalArtifactFixture()
	q := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now}
	fact := historicalConversationFact{ID: historicalTestID(62000), Device: historicalTestID(62001), Source: "browser", Tool: "synthetic", Provider: "synthetic.invalid", At: now.Add(-time.Minute), Kind: "prompt"}
	a := historicalConversationCountsFromFact(historicalConversationResolvedFact{Fact: fact, InitialKey: "conv:synthetic"}, [32]byte{1})
	a.DLPEvents = 1
	a.DLPValidUntil = now.Add(time.Minute)
	b := a
	b.DLPValidUntil = now.Add(2 * time.Minute)
	merged, e := mergeHistoricalConversationCounts(a, b, q)
	if e != nil || merged.DLPEvents != 2 || !merged.DLPValidUntil.Equal(a.DLPValidUntil) {
		t.Fatal("DLP minimum expiry lost", e)
	}
	if !historicalConversationDLPCountCurrent(merged, now) || historicalConversationDLPCountCurrent(merged, a.DLPValidUntil) {
		t.Fatal("expired aggregate remains usable")
	}
	b.DLPEvents = 0
	if historicalConversationCountsValid(b, q) {
		t.Fatal("zero count with deadline accepted")
	}
	b = a
	b.DLPEvents = 2
	if historicalConversationCountsValid(b, q) {
		t.Fatal("more DLP events than messages")
	}
	b = a
	b.DLPValidUntil = time.Time{}
	if historicalConversationCountsValid(b, q) {
		t.Fatal("positive count without deadline")
	}
}

func TestHistoricalConversationDLPRollupPersistsResumeAndExpiry(t *testing.T) {
	p, s, q, claimed := historicalDLPRollupFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	historicalDLPRollupAlterMarker(t, p, s, q, claimed, "00000000-0000-0000-0000-000000000002", func(v *historicalConversationDLPEvent) {
		v.Until = time.Now().UTC().Truncate(time.Microsecond).Add(-time.Second)
		if v.Trace != nil {
			v.Trace.Until = v.Until
		}
	})
	scanned, done := 0, false
	for iteration := 0; iteration < 4; iteration++ {
		w, e := s.advanceHistoricalConversationDLPRollup(ctx, claimed, p.a.config.RuntimeRole, ring)
		if e != nil || w.Scanned > 128 || w.Stored > 128 {
			t.Fatal(w, e)
		}
		scanned += w.Scanned
		if iteration == 0 {
			if _, e = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); e != nil {
				t.Fatal(e)
			}
			next, e := s.claim(ctx, p.org, historicalTestID(62002))
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.advanceHistoricalConversationDLPRollup(ctx, claimed, p.a.config.RuntimeRole, ring); e == nil {
				t.Fatal("old lease accepted")
			}
			claimed = next
		}
		if w.ScanComplete {
			done = true
			break
		}
	}
	if !done || scanned != 131 {
		t.Fatal("wrong marker scan", scanned)
	}
	v := historicalDLPRollupRead(t, p, s, q, claimed)
	if v.DLPEvents != 129 || v.Counted != 132 || v.Prompts != 130 || v.Responses != 1 || !v.HasAttachment || !v.DLPValidUntil.After(time.Now()) || v.DLPValidUntil.After(time.Now().Add(48*time.Hour)) {
		t.Fatal("incorrect DLP rollup", v.DLPEvents, v.Counted)
	}
	before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if before.Pages != 0 || before.State != "running" {
		t.Fatal("private count published as result")
	}
	w, e := s.advanceHistoricalConversationDLPRollup(ctx, claimed, p.a.config.RuntimeRole, ring)
	after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if e != nil || !w.ScanComplete || w.Stored != 0 || before.Checkpoint != after.Checkpoint || before.Used != after.Used || !bytes.Equal(before.Cursor, after.Cursor) {
		t.Fatal("completed rollup replay", e)
	}
	var charged int64
	if e = p.admin.QueryRow(ctx, `SELECT (SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_context_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_links WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_raw_groups WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_counts WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_dlp_events WHERE organization_id=$1 AND job_id=$2)`, p.org, claimed.Scope.Job).Scan(&charged); e != nil {
		t.Fatal(e)
	}
	if after.Used != charged+int64(len(after.Request)+len(after.Cursor)) {
		t.Fatal("rollup quota not exact")
	}
}

func TestHistoricalConversationDLPRollupQuotaAndAuthority(t *testing.T) {
	p, s, q, claimed := historicalDLPRollupFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if _, e := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=used_bytes WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); e != nil {
		t.Fatal(e)
	}
	if _, e := s.advanceHistoricalConversationDLPRollup(ctx, claimed, p.a.config.RuntimeRole, ring); e != errHistoricalJobQuota {
		t.Fatal("quota not refused", e)
	}
	after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if before.Checkpoint != after.Checkpoint || before.Used != after.Used || !bytes.Equal(before.Cursor, after.Cursor) || historicalDLPRollupRead(t, p, s, q, claimed).DLPEvents != 0 {
		t.Fatal("partial rollup committed")
	}
	if _, e := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job, before.Reserved); e != nil {
		t.Fatal(e)
	}
	if _, e := p.admin.Exec(ctx, `GRANT SELECT ON public.historical_conversation_counts TO `+p.a.config.RuntimeRole); e != nil {
		t.Fatal(e)
	}
	if _, e := s.advanceHistoricalConversationDLPRollup(ctx, claimed, p.a.config.RuntimeRole, ring); e == nil {
		t.Fatal("weakened counts ACL accepted")
	}
}

func TestHistoricalConversationDLPRollupMissingGroupRefuses(t *testing.T) {
	p, s, q, claimed := historicalDLPRollupFixture(t)
	ctx := context.Background()
	historicalDLPRollupAlterMarker(t, p, s, q, claimed, "00000000-0000-0000-0000-000000000001", func(v *historicalConversationDLPEvent) { v.Key = "conv:missing" })
	before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	for range 4 {
		_, e := s.advanceHistoricalConversationDLPRollup(ctx, claimed, p.a.config.RuntimeRole, historicalAuditWorkerRing(t))
		if e != nil {
			after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
			if before.Checkpoint != after.Checkpoint || before.Used != after.Used || !bytes.Equal(before.Cursor, after.Cursor) {
				t.Fatal("missing group committed a partial frame")
			}
			return
		}
		before = contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	}
	t.Fatal("missing raw group accepted")
}
