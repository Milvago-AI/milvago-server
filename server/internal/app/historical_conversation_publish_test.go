package app

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func historicalConversationPublishFixture(t *testing.T, extra ...func(*projectionFixture, historicalQuery)) (*projectionFixture, *historicalJobStore, historicalQuery, historicalJob) {
	t.Helper()
	ctx := context.Background()
	p, s, q, job := historicalCanonicalFixture(t, extra...)
	historicalCanonicalFinishAliases(t, p, s, job)
	if e := initializeHistoricalConversationMembers(ctx, p.admin, p.a.config.RuntimeRole); e != nil {
		t.Fatal(e)
	}
	ring := historicalAuditWorkerRing(t)
	steps := []func(context.Context, historicalJob, string, *historicalKeyRing) (historicalConversationScanWork, error){s.advanceHistoricalConversationCanonical,
		func(ctx context.Context, j historicalJob, r string, k *historicalKeyRing) (historicalConversationScanWork, error) {
			return s.advanceHistoricalConversationOutputSort(ctx, j, r, k, "members")
		},
		s.advanceHistoricalConversationMembers,
		func(ctx context.Context, j historicalJob, r string, k *historicalKeyRing) (historicalConversationScanWork, error) {
			return s.advanceHistoricalConversationOutputSort(ctx, j, r, k, "headers")
		},
	}
	for _, advance := range steps {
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
			t.Fatal("publication prerequisite incomplete")
		}
	}
	return p, s, q, job
}

func historicalConversationPublishedJob(t *testing.T, p *projectionFixture, claimed historicalJob) historicalJob {
	t.Helper()
	job := claimed
	if e := p.admin.QueryRow(context.Background(), `SELECT state,page_count,checkpoint_index,used_bytes,cursor_cipher FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job).Scan(&job.State, &job.Pages, &job.Checkpoint, &job.Used, &job.Cursor); e != nil {
		t.Fatal(e)
	}
	return job
}

func TestHistoricalConversationPublishManifestAndTypedBounds(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	q := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now}
	earliest := now.Add(-40 * time.Minute)
	m := historicalConversationManifest{Version: 1, Kind: "conversations-ready", Pages: 1, SourceGroups: 3, Groups: 3, Members: 136, Counted: 135, DLPEvents: 130, Earliest: earliest, DLPValidUntil: now.Add(time.Minute)}
	if !validateHistoricalConversationManifest(m, q, 2, now, earliest) {
		t.Fatal("inclusive earliest boundary rejected")
	}
	if validateHistoricalConversationManifest(m, q, 2, now, earliest.Add(time.Microsecond)) {
		t.Fatal("expired attachment prefix hidden by later counted minimum")
	}
	if validateHistoricalConversationManifest(m, q, 2, m.DLPValidUntil, earliest) {
		t.Fatal("DLP deadline boundary accepted")
	}
	malformed := []historicalConversationManifest{m, m, m, m, m}
	malformed[0].Members = 1
	malformed[1].Pages = 0
	malformed[2].DLPValidUntil = time.Time{}
	malformed[3].SourceGroups = 2
	malformed[4].Kind = "inventory-ready"
	for _, v := range malformed {
		if validateHistoricalConversationManifest(v, q, 2, now, q.From) {
			t.Fatal("invalid conversation manifest accepted")
		}
	}
	empty := historicalConversationManifest{Version: 1, Kind: "conversations-ready"}
	if !validateHistoricalConversationManifest(empty, q, 1, now, now) {
		t.Fatal("valid empty manifest refused")
	}
	wire, e := historicalConversationResultJSON(m)
	if e != nil {
		t.Fatal(e)
	}
	var got historicalConversationManifest
	if e = decodeHistoricalConversationValue(wire, &got); e != nil || got.Members != 136 {
		t.Fatal("manifest roundtrip", e)
	}
	for _, bad := range [][]byte{[]byte(`{"v":"data:image/png;base64,fake"}`), bytes.Replace(wire, []byte(`"v":1`), []byte(`"v":1,"v":1`), 1), append(wire, []byte(`{}`)...)} {
		if e = decodeHistoricalConversationValue(bad, &got); e == nil {
			t.Fatal("ambiguous or mistyped conversation JSON accepted")
		}
	}
}

func TestHistoricalConversationPublishRequiresFooterAndResumes(t *testing.T) {
	p, s, q, claimed := historicalConversationPublishFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	first, e := s.advanceHistoricalConversationPublish(ctx, claimed, p.a.config.RuntimeRole, ring)
	if e != nil || first.Complete || first.Scanned != 3 || first.Published != 3 {
		t.Fatal("data publication frame", first, e)
	}
	job := historicalConversationPublishedJob(t, p, claimed)
	if job.State != "running" || job.Pages != 1 || len(job.Cursor) == 0 {
		t.Fatal("partial headers marked complete")
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "result", 0
	if _, e = s.readPage(ctx, scope); e == nil {
		t.Fatal("running conversation page became readable")
	}
	if _, e = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job); e != nil {
		t.Fatal(e)
	}
	next, e := s.claim(ctx, p.org, historicalTestID(74000))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.advanceHistoricalConversationPublish(ctx, claimed, p.a.config.RuntimeRole, ring); e == nil {
		t.Fatal("stale publication lease accepted")
	}
	last, e := s.advanceHistoricalConversationPublish(ctx, next, p.a.config.RuntimeRole, ring)
	if e != nil || !last.Complete || last.Scanned != 0 {
		t.Fatal("footer completion", last, e)
	}
	job = historicalConversationPublishedJob(t, p, next)
	if job.State != "complete" || job.Pages != 2 || job.Cursor != nil {
		t.Fatal("footer did not atomically finalize")
	}
	cipher, e := s.readPage(ctx, scope)
	if e != nil {
		t.Fatal(e)
	}
	wire, e := ring.open(time.Now(), scope, cipher)
	if e != nil {
		t.Fatal(e)
	}
	var page historicalConversationPage
	if e = decodeHistoricalConversationValue(wire, &page); e != nil || len(page.Items) != 3 || page.Kind != "conversation-headers" {
		t.Fatal("published data page", e)
	}
	clear(wire)
	scope.Index = 1
	cipher, e = s.readPage(ctx, scope)
	if e != nil {
		t.Fatal(e)
	}
	wire, e = ring.open(time.Now(), scope, cipher)
	if e != nil {
		t.Fatal(e)
	}
	var manifest historicalConversationManifest
	if e = decodeHistoricalConversationValue(wire, &manifest); e != nil {
		t.Fatal(e)
	}
	clear(wire)
	if !validateHistoricalConversationManifest(manifest, q, job.Pages, time.Now(), q.From) || manifest.Groups != 3 || manifest.Members != 136 || manifest.Counted != 135 || manifest.DLPEvents != 130 || !manifest.Earliest.Equal(q.From.Add(30*time.Minute)) {
		t.Fatal("wrong final conversation manifest", manifest)
	}
	before := job
	if _, e = s.advanceHistoricalConversationPublish(ctx, next, p.a.config.RuntimeRole, ring); e == nil {
		t.Fatal("complete job republished")
	}
	job = historicalConversationPublishedJob(t, p, next)
	if before.Pages != job.Pages || before.Checkpoint != job.Checkpoint || before.Used != job.Used {
		t.Fatal("completed publication retry mutated state")
	}
	_, parts := historicalMemberPrivateRows(t, p, job)
	var results int64
	if e = p.admin.QueryRow(ctx, `SELECT coalesce(sum(octet_length(result_cipher)),0) FROM public.historical_pages WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job).Scan(&results); e != nil {
		t.Fatal(e)
	}
	if job.Used != parts+results+int64(len(job.Request)) {
		t.Fatal("completed conversation quota mismatch")
	}
}

func TestHistoricalConversationPublishEmptyManifestOnly(t *testing.T) {
	p, s, q, job := historicalConversationPublishFixture(t, func(_ *projectionFixture, q historicalQuery) { q.Filters.Providers[0] = "no-match.invalid" })
	w, e := s.advanceHistoricalConversationPublish(context.Background(), job, p.a.config.RuntimeRole, historicalAuditWorkerRing(t))
	if e != nil || !w.Complete || w.Published != 0 {
		t.Fatal("empty publication", w, e)
	}
	job = historicalConversationPublishedJob(t, p, job)
	if job.State != "complete" || job.Pages != 1 {
		t.Fatal("empty conversation result not footer-only")
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "result", 0
	cipher, e := s.readPage(context.Background(), scope)
	if e != nil {
		t.Fatal(e)
	}
	wire, e := historicalAuditWorkerRing(t).open(time.Now(), scope, cipher)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(wire)
	var m historicalConversationManifest
	if e = decodeHistoricalConversationValue(wire, &m); e != nil || !validateHistoricalConversationManifest(m, q, 1, time.Now(), time.Now()) || m.Groups != 0 || m.Members != 0 {
		t.Fatal("invalid empty manifest", e)
	}
}

func TestHistoricalConversationPublishQuotaRollsBackSourceAndPage(t *testing.T) {
	p, s, _, claimed := historicalConversationPublishFixture(t, func(p *projectionFixture, _ historicalQuery) {
		if _, e := p.admin.Exec(context.Background(), `UPDATE public.shadow_events SET conversation_id=$2 WHERE organization_id=$1 AND provider='chatgpt.com'`, p.org, strings.Repeat("\\", 200)); e != nil {
			t.Fatal(e)
		}
	})
	ctx := context.Background()
	before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if _, e := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=used_bytes WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); e != nil {
		t.Fatal(e)
	}
	if _, e := s.advanceHistoricalConversationPublish(ctx, claimed, p.a.config.RuntimeRole, historicalAuditWorkerRing(t)); e != errHistoricalJobQuota {
		t.Fatal("publication cursor capacity not refused", e)
	}
	after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if before.Checkpoint != after.Checkpoint || before.Used != after.Used || after.Pages != 0 || !bytes.Equal(before.Cursor, after.Cursor) {
		t.Fatal("quota committed partial page or cursor")
	}
	var n int
	if e := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_sort_runs WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job).Scan(&n); e != nil || n != 1 {
		t.Fatal("quota deleted source header", n, e)
	}
}

func TestHistoricalConversationPublishRechecksRetainedAttachmentBeforeFooter(t *testing.T) {
	p, s, q, claimed := historicalConversationPublishFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	earliest := q.From.Add(30 * time.Minute)
	update := func(at time.Time) {
		t.Helper()
		if _, e := p.admin.Exec(ctx, `INSERT INTO public.conversation_read_floors(organization_id,retained_after) VALUES($1,$2) ON CONFLICT(organization_id) DO UPDATE SET retained_after=excluded.retained_after`, p.org, at); e != nil {
			t.Fatal(e)
		}
	}
	update(earliest)
	if w, e := s.advanceHistoricalConversationPublish(ctx, claimed, p.a.config.RuntimeRole, ring); e != nil || w.Complete {
		t.Fatal("exact retained boundary refused", w, e)
	}
	before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	update(earliest.Add(time.Microsecond))
	if _, e := s.advanceHistoricalConversationPublish(ctx, claimed, p.a.config.RuntimeRole, ring); e != errHistoricalArtifactEvidence {
		t.Fatal("expired attachment metadata finalized using later counted First", e)
	}
	after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if before.Checkpoint != after.Checkpoint || before.Used != after.Used || after.Pages != 1 || after.State != "running" {
		t.Fatal("retention refusal finalized or changed output")
	}
	scope := claimed.Scope
	scope.Purpose, scope.Index = "result", 0
	if _, e := s.readPage(ctx, scope); e == nil {
		t.Fatal("expired partial page readable")
	}
}

func TestHistoricalConversationPublishDLPExpiresBeforeFooter(t *testing.T) {
	p, s, q, claimed := historicalConversationPublishFixture(t)
	ctx := context.Background()
	job := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	codec, e := newHistoricalConversationOutputCodec(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q, "headers")
	if e != nil {
		t.Fatal(e)
	}
	defer codec.clear()
	pos := historicalConversationSortPosition{Row: 3}
	k := pos.tokens()
	var n uint32
	var original []byte
	if e = p.admin.QueryRow(ctx, `SELECT checkpoint_index,fact_cipher FROM public.historical_conversation_sort_runs WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, job.Scope.Job, k.Scope[:], k.Event[:]).Scan(&n, &original); e != nil {
		t.Fatal(e)
	}
	row, e := codec.open(pos, n, original)
	if e != nil || row.Header.DLPEvents != 130 {
		t.Fatal("expiring header setup", e)
	}
	var aliasCheckpoint uint32
	var aliasOriginal []byte
	if e = p.admin.QueryRow(ctx, `SELECT checkpoint_index,fact_cipher FROM public.historical_conversation_aliases WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, job.Scope.Job, row.Group.Scope[:], row.Group.Event[:]).Scan(&aliasCheckpoint, &aliasOriginal); e != nil {
		t.Fatal(e)
	}
	alias, e := openHistoricalConversationAlias(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, row.Group, aliasCheckpoint, aliasOriginal)
	if e != nil || alias.MemberProof == nil {
		t.Fatal("expiry fixture membership proof", e)
	}
	deadline := time.Now().UTC().Truncate(time.Microsecond).Add(3 * time.Second)
	row.Header.DLPValidUntil = deadline
	// This is a synthetic retained-header expiry boundary fixture, not a replay
	// of a changed source policy. Since the proof now binds DLP too, reseal the
	// matching fixture proof; an unmatched header is correctly refused earlier.
	alias.MemberProof.Digest, e = historicalConversationMemberDigest(*row.Header)
	if e != nil {
		t.Fatal(e)
	}
	_, aliasCipher, e := sealHistoricalConversationAlias(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, aliasCheckpoint, alias)
	if e != nil {
		t.Fatal(e)
	}
	cipher, e := codec.seal(pos, n, row)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.admin.Exec(ctx, `UPDATE public.historical_conversation_sort_runs SET fact_cipher=$5 WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, job.Scope.Job, k.Scope[:], k.Event[:], cipher); e != nil {
		t.Fatal(e)
	}
	if _, e = p.admin.Exec(ctx, `UPDATE public.historical_conversation_aliases SET fact_cipher=$5 WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, job.Scope.Job, row.Group.Scope[:], row.Group.Event[:], aliasCipher); e != nil {
		t.Fatal(e)
	}
	if _, e = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET used_bytes=used_bytes+$3 WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job, len(cipher)-len(original)+len(aliasCipher)-len(aliasOriginal)); e != nil {
		t.Fatal(e)
	}
	if w, e := s.advanceHistoricalConversationPublish(ctx, claimed, p.a.config.RuntimeRole, historicalAuditWorkerRing(t)); e != nil || w.Complete {
		t.Fatal("live DLP header publication", w, e)
	}
	before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	time.Sleep(max(time.Duration(0), time.Until(deadline)+20*time.Millisecond))
	if _, e = s.advanceHistoricalConversationPublish(ctx, claimed, p.a.config.RuntimeRole, historicalAuditWorkerRing(t)); e != errHistoricalArtifactEvidence {
		t.Fatal("expired DLP evidence finalized", e)
	}
	after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if after.State != "running" || after.Pages != before.Pages || after.Checkpoint != before.Checkpoint || after.Used != before.Used {
		t.Fatal("DLP refusal changed output")
	}
}

func TestHistoricalConversationPublishRequiresCurrentMemberProof(t *testing.T) {
	p, s, q, claimed := historicalConversationPublishFixture(t)
	ctx := context.Background()
	job := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	raw, e := historicalConversationRawGroupRoot(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	k, e := historicalConversationRawGroupAddress(raw, historicalConversationScope{p.device, "browser", "synthetic", "chatgpt.com"}, "conv:counts-thread")
	if e != nil {
		t.Fatal(e)
	}
	var n uint32
	var wire []byte
	if e = p.admin.QueryRow(ctx, `SELECT checkpoint_index,fact_cipher FROM public.historical_conversation_aliases WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, job.Scope.Job, k.Scope[:], k.Event[:]).Scan(&n, &wire); e != nil {
		t.Fatal(e)
	}
	v, e := openHistoricalConversationAlias(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, k, n, wire)
	if e != nil || v.MemberProof == nil {
		t.Fatal("missing proof setup", e)
	}
	old := len(wire)
	v.MemberProof = nil
	_, wire, e = sealHistoricalConversationAlias(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, n, v)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.admin.Exec(ctx, `UPDATE public.historical_conversation_aliases SET fact_cipher=$5 WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, job.Scope.Job, k.Scope[:], k.Event[:], wire); e != nil {
		t.Fatal(e)
	}
	if _, e = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET used_bytes=used_bytes+$3 WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job, len(wire)-old); e != nil {
		t.Fatal(e)
	}
	before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if _, e = s.advanceHistoricalConversationPublish(ctx, claimed, p.a.config.RuntimeRole, historicalAuditWorkerRing(t)); e != errHistoricalArtifactEvidence {
		t.Fatal("publisher trusted old sort proof after member proof vanished", e)
	}
	after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if before.Checkpoint != after.Checkpoint || before.Used != after.Used || after.Pages != 0 {
		t.Fatal("missing proof committed publication")
	}
	_ = q
}
