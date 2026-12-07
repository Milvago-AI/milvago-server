package app

import (
	"bytes"
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func historicalCanonicalFixture(t *testing.T, extra ...func(*projectionFixture, historicalQuery)) (*projectionFixture, *historicalJobStore, historicalQuery, historicalJob) {
	t.Helper()
	ctx := context.Background()
	p, s, q, job := historicalConversationDLPFixture(t, func(p *projectionFixture, q historicalQuery) {
		tag, e := p.admin.Exec(ctx, `UPDATE public.shadow_events SET provider='chatgpt.com' WHERE organization_id=$1 AND provider='synthetic.invalid'`, p.org)
		if e != nil || tag.RowsAffected() != 134 {
			t.Fatal("canonical fixture provider setup", e)
		}
		q.Filters.Providers[0] = "chatgpt.com"
		for _, row := range []struct {
			id                                       int
			at                                       time.Time
			kind, conv, corr, model, effort, session string
			chars                                    int
		}{
			{64000, q.From.Add(3 * time.Hour), "prompt", "", "opening-link", "model-opening", "low", "signed_out", 10},
			{64001, q.From.Add(210 * time.Minute), "navigation", "navigation-only", "", "", "", "", 0},
			{64002, q.From.Add(4 * time.Hour), "response", "canonical-thread", "named-link", "model-final", "medium", "signed_in", 11},
		} {
			if _, e = p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,conversation_id,correlation_id,model,effort,session) VALUES($1,$2,$3,$4,$5,'chatgpt.com','synthetic','browser','observed',1,$6,'unknown',$7,$8,$9,$10,$11)`, p.org, p.device, historicalTestID(row.id), row.at, row.kind, row.chars, row.conv, row.corr, row.model, row.effort, row.session); e != nil {
				t.Fatal(e)
			}
		}
		if _, e = p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,conversation_id) SELECT $1,$2,lpad(to_hex(65000+n),32,'0')::uuid,$3::timestamptz+n*interval '1 second','prompt','chatgpt.com','synthetic','browser','observed',1,1,'unknown','context-'||repeat('x',170)||lpad(n::text,3,'0') FROM generate_series(1,128)n`, p.org, p.device, q.From.Add(-30*time.Minute)); e != nil {
			t.Fatal(e)
		}
		for _, hook := range extra {
			hook(p, q)
		}
	})
	for _, init := range []func(context.Context, *pgxpool.Pool, string) error{initializeHistoricalConversationDLPEvents, initializeHistoricalConversationSortRuns, initializeHistoricalConversationAliases, initializeHistoricalConversationCanonicalCounts} {
		for range 2 {
			if e := init(ctx, p.admin, p.a.config.RuntimeRole); e != nil {
				t.Fatal(e)
			}
		}
	}
	ring := historicalAuditWorkerRing(t)
	for _, advance := range []func(context.Context, historicalJob, string, *historicalKeyRing) (historicalConversationScanWork, error){s.advanceHistoricalConversationDLP, s.advanceHistoricalConversationDLPRollup, s.advanceHistoricalConversationSort} {
		done := false
		for range 16 {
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
			t.Fatal("canonical prerequisite incomplete")
		}
	}
	if _, e := s.advanceHistoricalConversationCanonical(ctx, job, p.a.config.RuntimeRole, ring); e == nil {
		t.Fatal("canonical fold accepted incomplete alias proof")
	}
	return p, s, q, job
}

func historicalCanonicalFinishAliases(t *testing.T, p *projectionFixture, s *historicalJobStore, job historicalJob) {
	t.Helper()
	for range 8 {
		w, e := s.advanceHistoricalConversationAliases(context.Background(), job, p.a.config.RuntimeRole, historicalAuditWorkerRing(t))
		if e != nil || w.Scanned > 64 || w.Stored > 65 {
			t.Fatal(w, e)
		}
		if w.ScanComplete {
			return
		}
	}
	t.Fatal("alias stage incomplete")
}

func historicalCanonicalPrivateRows(t *testing.T, p *projectionFixture, job historicalJob) (int, int64) {
	t.Helper()
	total := 0
	var charged int64
	for _, name := range []string{"historical_conversation_facts", "historical_conversation_context_facts", "historical_conversation_links", "historical_conversation_raw_groups", "historical_conversation_counts", "historical_conversation_dlp_events", "historical_conversation_sort_runs", "historical_conversation_aliases", "historical_conversation_canonical_counts"} {
		var n int
		var bytes int64
		if e := p.admin.QueryRow(context.Background(), `SELECT count(*),coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.`+pgx.Identifier{name}.Sanitize()+` WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job).Scan(&n, &bytes); e != nil {
			t.Fatal(e)
		}
		total += n
		charged += bytes
	}
	return total, charged
}

func TestHistoricalConversationAliasCipherScopeAndCanonicalPurpose(t *testing.T) {
	now, root, job := historicalArtifactFixture()
	job.Purpose, job.Index = "request", 0
	scope := historicalConversationScope{historicalTestID(64003), "browser", "synthetic", "chatgpt.com"}
	raw, e := historicalConversationRawGroupRoot(now, root, job)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	address, e := historicalConversationRawGroupAddress(raw, scope, "corr:opening")
	if e != nil {
		t.Fatal(e)
	}
	v := historicalConversationAlias{Scope: scope, ScopeToken: address.Scope, Initial: "corr:opening", Canonical: "conv:named"}
	k, wire, e := sealHistoricalConversationAlias(now, root, job, 1, v)
	if e != nil {
		t.Fatal(e)
	}
	got, e := openHistoricalConversationAlias(now, root, job, k, 1, wire)
	if e != nil || got != v {
		t.Fatal("alias roundtrip", e)
	}
	if _, e = openHistoricalConversationAlias(now, root, job, k, 2, wire); e == nil {
		t.Fatal("alias checkpoint substitution")
	}
	wrong := k
	wrong.Event[0] ^= 1
	if _, e = openHistoricalConversationAlias(now, root, job, wrong, 1, wire); e == nil {
		t.Fatal("alias address substitution")
	}
	v.Scope.Provider = "synthetic.invalid"
	if historicalConversationAliasValid(v) {
		t.Fatal("opening recovery allowed outside its provider")
	}
	v.Scope = scope
	v.Initial = "conv:other"
	if historicalConversationAliasValid(v) {
		t.Fatal("named conversation remapped")
	}
	q := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now}
	fact := historicalConversationFact{ID: historicalTestID(64004), Device: scope.Device, Source: scope.Source, Tool: scope.Tool, Provider: scope.Provider, At: now.Add(-time.Minute), Kind: "prompt"}
	count := historicalConversationCountsFromFact(historicalConversationResolvedFact{Fact: fact, InitialKey: "conv:named"}, address.Scope)
	k, wire, e = sealHistoricalConversationCanonicalCounts(now, root, job, q, 1, count)
	if e != nil {
		t.Fatal(e)
	}
	opened, e := openHistoricalConversationCanonicalCounts(now, root, job, q, k, 1, wire)
	if e != nil || !reflect.DeepEqual(opened, count) {
		t.Fatal("canonical counts roundtrip", e)
	}
	if _, e = openHistoricalConversationCounts(now, root, job, q, k, 1, wire); e == nil {
		t.Fatal("canonical ciphertext accepted as raw counter")
	}
	if _, e = openHistoricalConversationCanonicalCounts(now, root, job, q, k, 2, wire); e == nil {
		t.Fatal("canonical checkpoint substitution")
	}
}

func TestHistoricalConversationCanonicalChainPreservesCountsAndResume(t *testing.T) {
	p, s, q, claimed := historicalCanonicalFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	aliasCount, done, replaced := 0, false, false
	for range 8 {
		w, e := s.advanceHistoricalConversationAliases(ctx, claimed, p.a.config.RuntimeRole, ring)
		if e != nil || w.Scanned > 64 || w.Stored > 65 {
			t.Fatal(w, e)
		}
		aliasCount += w.Stored
		if !replaced {
			if _, e = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); e != nil {
				t.Fatal(e)
			}
			next, e := s.claim(ctx, p.org, historicalTestID(64005))
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.advanceHistoricalConversationAliases(ctx, claimed, p.a.config.RuntimeRole, ring); e == nil {
				t.Fatal("stale alias lease accepted")
			}
			claimed = next
			replaced = true
		}
		if w.ScanComplete {
			done = true
			break
		}
	}
	if !done || aliasCount != 132 {
		t.Fatal("raw alias population changed", aliasCount)
	}
	var runs int
	if e := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_sort_runs WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job).Scan(&runs); e != nil || runs != 0 {
		t.Fatal("consumed final sort retained", runs, e)
	}
	for range 4 {
		w, e := s.advanceHistoricalConversationCanonical(ctx, claimed, p.a.config.RuntimeRole, ring)
		if e != nil || w.Scanned > 128 || w.Stored > 128 {
			t.Fatal(w, e)
		}
		if w.ScanComplete {
			done = true
			break
		}
		done = false
	}
	if !done {
		t.Fatal("canonical fold did not finish")
	}
	job := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	rows, e := p.admin.Query(ctx, `SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_canonical_counts WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job)
	if e != nil {
		t.Fatal(e)
	}
	got := map[string]historicalConversationCounts{}
	var members, counted, dlp int64
	for rows.Next() {
		var a, b, wire []byte
		var n uint32
		if e = rows.Scan(&a, &b, &n, &wire); e != nil {
			t.Fatal(e)
		}
		if n > job.Checkpoint {
			t.Fatal("uncommitted canonical row")
		}
		v, e := openHistoricalConversationCanonicalCounts(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q, historicalConversationFactTokens{[32]byte(a), [32]byte(b)}, n, wire)
		if e != nil {
			t.Fatal(e)
		}
		if _, duplicate := got[v.Key]; duplicate {
			t.Fatal("canonical duplicate")
		}
		got[v.Key] = v
		members += v.Members
		counted += v.Counted
		dlp += v.DLPEvents
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		t.Fatal(e)
	}
	if len(got) != 3 || members != 136 || counted != 135 || dlp != 130 {
		t.Fatal("canonical total mismatch", len(got), members, counted, dlp)
	}
	original := got["conv:counts-thread"]
	if original.Members != 133 || original.Counted != 132 || original.DLPEvents != 130 || original.Model.Value != "model-two" || original.Effort.Value != "high" || original.Session.Value != "signed_out" || original.First == nil || !original.First.At.Equal(q.From.Add(time.Hour)) {
		t.Fatal("context changed selected counters")
	}
	merged := got["conv:canonical-thread"]
	if merged.Counted != 2 || merged.Prompts != 1 || merged.Responses != 1 || merged.Navigations != 0 || merged.Model.Value != "model-final" || merged.Effort.Value != "medium" || merged.Session.Value != "signed_in" || merged.First == nil || merged.Last == nil || !merged.First.At.Equal(q.From.Add(3*time.Hour)) || !merged.Last.At.Equal(q.From.Add(4*time.Hour)) {
		t.Fatal("opening recovery lost exact counters or independent labels")
	}
	if got["conv:navigation-only"].Navigations != 1 {
		t.Fatal("navigation-only group changed opening predecessor")
	}
	if job.State != "running" || job.Pages != 0 {
		t.Fatal("canonical private stage published result")
	}
	before := job
	if w, e := s.advanceHistoricalConversationCanonical(ctx, claimed, p.a.config.RuntimeRole, ring); e != nil || !w.ScanComplete || w.Stored != 0 {
		t.Fatal("canonical replay", e)
	}
	job = contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if job.Used != before.Used || job.Checkpoint != before.Checkpoint {
		t.Fatal("canonical replay charged twice")
	}
	previous, charge := historicalCanonicalPrivateRows(t, p, job)
	if job.Used != charge+int64(len(job.Request)+len(job.Cursor)) {
		t.Fatal("canonical quota not exact")
	}
	collected := false
	for range 64 {
		ended, e := s.cleanup(ctx, p.org, job.Scope.Job, job.Scope.Actor, true)
		if e != nil {
			t.Fatal(e)
		}
		n, _ := historicalCanonicalPrivateRows(t, p, job)
		if previous-n > 32 || ended && n != 0 {
			t.Fatal("combined staging GC exceeded32", previous, n)
		}
		previous = n
		if ended {
			collected = true
			break
		}
	}
	if !collected {
		t.Fatal("canonical GC unfinished")
	}
	if jobs, _ := historicalBudget(t, s, p.org); jobs != 0 {
		t.Fatal("canonical reservation leaked")
	}
}

func TestHistoricalConversationCanonicalQuotaAndAuthority(t *testing.T) {
	p, s, _, claimed := historicalCanonicalFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	for _, stage := range []struct {
		advance func(context.Context, historicalJob, string, *historicalKeyRing) (historicalConversationScanWork, error)
		table   string
	}{{s.advanceHistoricalConversationAliases, "historical_conversation_aliases"}, {s.advanceHistoricalConversationCanonical, "historical_conversation_canonical_counts"}} {
		before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
		if _, e := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=used_bytes WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); e != nil {
			t.Fatal(e)
		}
		if _, e := stage.advance(ctx, claimed, p.a.config.RuntimeRole, ring); e != errHistoricalJobQuota {
			t.Fatal("stage quota not refused", stage.table, e)
		}
		after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
		var n int
		if e := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.`+pgx.Identifier{stage.table}.Sanitize()+` WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job).Scan(&n); e != nil || n != 0 {
			t.Fatal("stage partial writes", n, e)
		}
		if before.Checkpoint != after.Checkpoint || before.Used != after.Used || !bytes.Equal(before.Cursor, after.Cursor) {
			t.Fatal("stage quota changed checkpoint")
		}
		if _, e := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job, before.Reserved); e != nil {
			t.Fatal(e)
		}
		if stage.table == "historical_conversation_aliases" {
			historicalCanonicalFinishAliases(t, p, s, claimed)
		}
	}
	api, e := tenantTx(ctx, p.a.db, p.org)
	if e != nil {
		t.Fatal(e)
	}
	if e = requireHistoricalErasureInvalidation(ctx, api); e != nil {
		t.Fatal("canonical intact erasure refused", e)
	}
	rollbackReadmodelWork(api)
	api, e = tenantTx(ctx, p.a.db, p.org)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = api.Exec(ctx, `SELECT fact_cipher FROM public.historical_conversation_canonical_counts`); e == nil {
		t.Fatal("API raw canonical SELECT")
	}
	rollbackReadmodelWork(api)
	role := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	if _, e = p.admin.Exec(ctx, `GRANT SELECT ON public.historical_conversation_canonical_counts TO `+role); e != nil {
		t.Fatal(e)
	}
	if _, e = s.advanceHistoricalConversationCanonical(ctx, claimed, p.a.config.RuntimeRole, ring); e == nil {
		t.Fatal("exposed canonical storage accepted")
	}
	if e = initializeHistoricalConversationCanonicalCounts(ctx, p.admin, p.a.config.RuntimeRole); e == nil {
		t.Fatal("canonical initializer accepted altered ACL")
	}
	api, e = tenantTx(ctx, p.a.db, p.org)
	if e != nil {
		t.Fatal(e)
	}
	defer rollbackReadmodelWork(api)
	if e = requireHistoricalErasureInvalidation(ctx, api); e == nil {
		t.Fatal("exposed canonical erasure accepted")
	}
}

func TestHistoricalConversationCanonicalMissingAliasRefuses(t *testing.T) {
	p, s, _, claimed := historicalCanonicalFixture(t)
	ctx := context.Background()
	historicalCanonicalFinishAliases(t, p, s, claimed)
	before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	scope := historicalConversationScope{p.device, "browser", "synthetic", "chatgpt.com"}
	raw, e := historicalConversationRawGroupRoot(time.Now(), bytes.Repeat([]byte{71}, 32), before.Scope)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	k, e := historicalConversationRawGroupAddress(raw, scope, "conv:counts-thread")
	if e != nil {
		t.Fatal(e)
	}
	if tag, e := p.admin.Exec(ctx, `DELETE FROM public.historical_conversation_aliases WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, before.Scope.Job, k.Scope[:], k.Event[:]); e != nil || tag.RowsAffected() != 1 {
		t.Fatal("missing alias setup", e)
	}
	if _, e = s.advanceHistoricalConversationCanonical(ctx, claimed, p.a.config.RuntimeRole, historicalAuditWorkerRing(t)); e == nil {
		t.Fatal("raw counter with missing alias silently omitted")
	}
	after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if before.Checkpoint != after.Checkpoint || before.Used != after.Used || !bytes.Equal(before.Cursor, after.Cursor) {
		t.Fatal("missing alias changed checkpoint")
	}
}
