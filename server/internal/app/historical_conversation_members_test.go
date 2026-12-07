package app

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func historicalMembersFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery, historicalJob) {
	t.Helper()
	p, s, q, job := historicalOutputFixture(t)
	ctx := context.Background()
	for range 2 {
		if e := initializeHistoricalConversationMembers(ctx, p.admin, p.a.config.RuntimeRole); e != nil {
			t.Fatal(e)
		}
	}
	for range 12 {
		w, e := s.advanceHistoricalConversationOutputSort(ctx, job, p.a.config.RuntimeRole, historicalAuditWorkerRing(t), "members")
		if e != nil {
			t.Fatal(e)
		}
		if w.ScanComplete {
			return p, s, q, job
		}
	}
	t.Fatal("membership sort prerequisite incomplete")
	return nil, nil, q, job
}

func historicalFinishMembers(t *testing.T, p *projectionFixture, s *historicalJobStore, job historicalJob) {
	t.Helper()
	for range 8 {
		w, e := s.advanceHistoricalConversationMembers(context.Background(), job, p.a.config.RuntimeRole, historicalAuditWorkerRing(t))
		if e != nil || w.Scanned > 64 || w.Stored > 64 {
			t.Fatal(w, e)
		}
		if w.ScanComplete {
			return
		}
	}
	t.Fatal("membership index incomplete")
}

func historicalMemberPrivateRows(t *testing.T, p *projectionFixture, job historicalJob) (int, int64) {
	t.Helper()
	total, charge := historicalCanonicalPrivateRows(t, p, job)
	var n int
	var bytes int64
	if e := p.admin.QueryRow(context.Background(), `SELECT count(*),coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_members WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job).Scan(&n, &bytes); e != nil {
		t.Fatal(e)
	}
	return total + n, charge + bytes
}

func TestHistoricalConversationMembersCipherAndWorstCursor(t *testing.T) {
	now, root, job := historicalArtifactFixture()
	job.Purpose, job.Index = "request", 0
	q := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now}
	c, e := newHistoricalConversationMemberCodec(now, root, job, q)
	if e != nil {
		t.Fatal(e)
	}
	defer c.clear()
	f := historicalConversationFact{ID: historicalTestID(73000), Device: historicalTestID(73001), At: now.Add(-time.Minute), Kind: "prompt", Source: "browser", Tool: "synthetic", Provider: "synthetic.invalid", Characters: 1}
	row := historicalOutputMember(t, c.output, f, "conv:synthetic", true)
	wire, e := c.seal(row.Group, 1, 1, row)
	if e != nil {
		t.Fatal(e)
	}
	got, e := c.open(row.Group, 1, 1, wire)
	if e != nil || !reflect.DeepEqual(got, row) {
		t.Fatal("indexed member roundtrip", e)
	}
	if _, e = c.open(row.Group, 2, 1, wire); e == nil {
		t.Fatal("member ordinal substitution")
	}
	if _, e = c.open(row.Group, 1, 2, wire); e == nil {
		t.Fatal("member checkpoint substitution")
	}
	bad := row.Group
	bad.Scope[0] ^= 1
	if _, e = c.open(bad, 1, 1, wire); e == nil {
		t.Fatal("member group substitution")
	}
	if _, e = c.output.open(historicalConversationSortPosition{Row: 1}, 1, wire); e == nil {
		t.Fatal("durable member accepted as sort input")
	}
	f.Source = strings.Repeat("\\", 32)
	f.Tool = strings.Repeat("\\", 1024)
	f.Provider = strings.Repeat("\\", 253)
	f.Model = strings.Repeat("\\", 1024)
	f.Effort = strings.Repeat("\\", 200)
	f.Session = "signed_out"
	f.Action = "blocked"
	f.HasAttachment = true
	row = historicalOutputMember(t, c.output, f, "conv:"+strings.Repeat("\\", 200), true)
	fold := historicalConversationCountsFromFact(historicalConversationResolvedFact{Fact: f, InitialKey: row.Member.Key}, row.Group.Scope)
	ordinal := uint64(1<<40 - 2)
	fold.Members, fold.Counted, fold.Prompts, fold.Blocked = int64(ordinal), int64(ordinal), int64(ordinal), int64(ordinal)
	fold.DLPEvents, fold.DLPValidUntil = int64(ordinal), now.Add(time.Hour)
	end := historicalUTCDay(q.Until)
	if end.Before(q.Until) {
		end = end.Add(24 * time.Hour)
	}
	order := row.order("members")
	progress := historicalConversationMemberProgress{Phase: "conversation-members-v1", Selected: historicalEventCursor{Day: end, Done: true}, Pass: 33, Total: 1 << 40, Earliest: f.At, Read: ordinal, Group: row.Group, Ordinal: ordinal, Fold: &fold, Last: &order}
	encoded, e := historicalConversationCursorJSON(progress)
	if e != nil || len(encoded) > 8192 {
		t.Fatal("valid worst-case member cursor exceeds8KiB", len(encoded), e)
	}
	decoded, e := decodeHistoricalConversationMemberProgress(encoded, q)
	if e != nil || decoded.Fold.Model.Value != f.Model || decoded.Fold.Scope.Tool != f.Tool || decoded.Fold.Key != row.Member.Key {
		t.Fatal("member cursor truncated or rejected", e)
	}
	scope := job
	scope.Purpose, scope.Index = "cursor", 1
	if _, e = sealHistoricalArtifact(now, root, scope, encoded); e != nil {
		t.Fatal("worst-case cursor cannot be sealed", e)
	}
	alias := historicalConversationAlias{Scope: fold.Scope, ScopeToken: fold.ScopeToken, Initial: fold.Key, Canonical: fold.Key}
	older := struct {
		Scope      historicalConversationScope `json:"scope"`
		ScopeToken [32]byte                    `json:"scope_token"`
		Initial    string                      `json:"initial"`
		Canonical  string                      `json:"canonical"`
	}{alias.Scope, alias.ScopeToken, alias.Initial, alias.Canonical}
	oldJSON, _ := json.Marshal(older)
	currentJSON, _ := json.Marshal(alias)
	if !bytes.Equal(oldJSON, currentJSON) {
		t.Fatal("nil member proof changed previous alias wire format")
	}
	digest, e := historicalConversationMemberDigest(fold)
	if e != nil {
		t.Fatal(e)
	}
	alias.MemberProof = &historicalConversationMemberProof{fold.Members, fold.Counted, digest}
	if !historicalConversationAliasValid(alias) {
		t.Fatal("valid canonical membership proof rejected")
	}
	alias.Initial = "corr:other"
	if historicalConversationAliasValid(alias) {
		t.Fatal("membership proof attached to remapping alias")
	}
}

func TestHistoricalConversationMembersPagesProofAndResume(t *testing.T) {
	p, s, q, claimed := historicalMembersFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	done, replaced := false, false
	for range 8 {
		w, e := s.advanceHistoricalConversationMembers(ctx, claimed, p.a.config.RuntimeRole, ring)
		if e != nil || w.Scanned > 64 || w.Stored > 64 {
			t.Fatal(w, e)
		}
		if !replaced {
			if _, e = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); e != nil {
				t.Fatal(e)
			}
			next, e := s.claim(ctx, p.org, historicalTestID(73002))
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.advanceHistoricalConversationMembers(ctx, claimed, p.a.config.RuntimeRole, ring); e == nil {
				t.Fatal("stale member lease accepted")
			}
			claimed = next
			replaced = true
		}
		if w.ScanComplete {
			done = true
			break
		}
	}
	if !done {
		t.Fatal("member index did not finish")
	}
	before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if w, e := s.advanceHistoricalConversationMembers(ctx, claimed, p.a.config.RuntimeRole, ring); e != nil || !w.ScanComplete || w.Stored != 0 {
		t.Fatal("member index replay", e)
	}
	job := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if before.Checkpoint != job.Checkpoint || before.Used != job.Used {
		t.Fatal("member replay charged twice")
	}
	c, e := newHistoricalConversationMemberCodec(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q)
	if e != nil {
		t.Fatal(e)
	}
	defer c.clear()
	tx, e := s.begin(ctx, p.org)
	if e != nil {
		t.Fatal(e)
	}
	groups := []struct {
		key              string
		members, counted int
	}{{"conv:counts-thread", 133, 132}, {"conv:canonical-thread", 2, 2}, {"conv:navigation-only", 1, 1}}
	total, counted := 0, 0
	for _, g := range groups {
		token, e := historicalConversationRawGroupAddress(c.output.raw, historicalConversationScope{p.device, "browser", "synthetic", "chatgpt.com"}, g.key)
		if e != nil {
			t.Fatal(e)
		}
		seen := map[string]bool{}
		n, eligible := 0, 0
		for uint64(n) < uint64(g.members) {
			items, e := c.read(ctx, tx, job, token, uint64(n), min(uint64(128), uint64(g.members-n)))
			if e != nil {
				t.Fatal(e)
			}
			for _, item := range items {
				if item.Member.Key != g.key || seen[item.Member.Fact.ID] {
					t.Fatal("member page wrong group or duplicate")
				}
				seen[item.Member.Fact.ID] = true
				if item.Member.Counted {
					eligible++
				}
			}
			n += len(items)
		}
		if n != g.members || eligible != g.counted {
			t.Fatal("member page population", g.key, n, eligible)
		}
		total += n
		counted += eligible
	}
	rollbackReadmodelWork(tx)
	if total != 136 || counted != 135 {
		t.Fatal("indexed members dropped")
	}
	var runs int
	if e = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_sort_runs WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job).Scan(&runs); e != nil || runs != 0 {
		t.Fatal("member source run not consumed", e)
	}
	done = false
	for range 4 {
		w, e := s.advanceHistoricalConversationOutputSort(ctx, claimed, p.a.config.RuntimeRole, ring, "headers")
		if e != nil {
			t.Fatal(e)
		}
		if w.ScanComplete {
			done = true
			break
		}
	}
	if !done {
		t.Fatal("header output sort did not finish after membership proof")
	}
	job = contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	header, e := newHistoricalConversationOutputCodec(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q, "headers")
	if e != nil {
		t.Fatal(e)
	}
	defer header.clear()
	tx, e = s.begin(ctx, p.org)
	if e != nil {
		t.Fatal(e)
	}
	rows, _, e := header.readRun(ctx, tx, job, 0, 0, 0, 3)
	if e != nil {
		t.Fatal(e)
	}
	rollbackReadmodelWork(tx)
	expected := []string{"conv:canonical-thread", "conv:navigation-only", "conv:counts-thread"}
	for i, v := range rows {
		if v.Header.Key != expected[i] {
			t.Fatal("headers not latest first", v.Header.Key)
		}
	}
	if job.Pages != 0 || job.State != "running" {
		t.Fatal("member index published incomplete result")
	}
	previous, charge := historicalMemberPrivateRows(t, p, job)
	if job.Used != charge+int64(len(job.Request)+len(job.Cursor)) {
		t.Fatal("ten-table member quota not exact")
	}
	complete := false
	for range 72 {
		ended, e := s.cleanup(ctx, p.org, job.Scope.Job, job.Scope.Actor, true)
		if e != nil {
			t.Fatal(e)
		}
		n, _ := historicalMemberPrivateRows(t, p, job)
		if previous-n > 32 || ended && n != 0 {
			t.Fatal("membership GC exceeded32combined")
		}
		previous = n
		if ended {
			complete = true
			break
		}
	}
	if !complete {
		t.Fatal("membership cleanup incomplete")
	}
	if n, _ := historicalBudget(t, s, p.org); n != 0 {
		t.Fatal("member reservation leaked")
	}
}

func TestHistoricalConversationMembersQuotaAndAuthority(t *testing.T) {
	p, s, _, claimed := historicalMembersFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if _, e := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=used_bytes WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); e != nil {
		t.Fatal(e)
	}
	if _, e := s.advanceHistoricalConversationMembers(ctx, claimed, p.a.config.RuntimeRole, ring); e != errHistoricalJobQuota {
		t.Fatal("member quota not refused", e)
	}
	after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	var n int
	if e := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_members WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job).Scan(&n); e != nil || n != 0 {
		t.Fatal("partial member writes", n, e)
	}
	if before.Checkpoint != after.Checkpoint || before.Used != after.Used || !bytes.Equal(before.Cursor, after.Cursor) {
		t.Fatal("member quota advanced checkpoint")
	}
	if _, e := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job, before.Reserved); e != nil {
		t.Fatal(e)
	}
	api, e := tenantTx(ctx, p.a.db, p.org)
	if e != nil {
		t.Fatal(e)
	}
	if e = requireHistoricalErasureInvalidation(ctx, api); e != nil {
		t.Fatal("intact member erasure refused", e)
	}
	rollbackReadmodelWork(api)
	api, e = tenantTx(ctx, p.a.db, p.org)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = api.Exec(ctx, `SELECT fact_cipher FROM public.historical_conversation_members`); e == nil {
		t.Fatal("API raw member SELECT")
	}
	rollbackReadmodelWork(api)
	if _, e = p.admin.Exec(ctx, `GRANT SELECT ON public.historical_conversation_members TO `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); e != nil {
		t.Fatal(e)
	}
	if _, e = s.advanceHistoricalConversationMembers(ctx, claimed, p.a.config.RuntimeRole, ring); e == nil {
		t.Fatal("exposed member storage accepted")
	}
	if e = initializeHistoricalConversationMembers(ctx, p.admin, p.a.config.RuntimeRole); e == nil {
		t.Fatal("member initializer accepted altered ACL")
	}
	api, e = tenantTx(ctx, p.a.db, p.org)
	if e != nil {
		t.Fatal(e)
	}
	defer rollbackReadmodelWork(api)
	if e = requireHistoricalErasureInvalidation(ctx, api); e == nil {
		t.Fatal("exposed member erasure accepted")
	}
}

func TestHistoricalConversationMembersInconsistentCounterRefuses(t *testing.T) {
	p, s, q, claimed := historicalMembersFixture(t)
	ctx := context.Background()
	job := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	c, e := newHistoricalConversationMemberCodec(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q)
	if e != nil {
		t.Fatal(e)
	}
	defer c.clear()
	k, e := historicalConversationRawGroupAddress(c.output.raw, historicalConversationScope{p.device, "browser", "synthetic", "chatgpt.com"}, "conv:counts-thread")
	if e != nil {
		t.Fatal(e)
	}
	var n uint32
	var wire []byte
	if e = p.admin.QueryRow(ctx, `SELECT checkpoint_index,fact_cipher FROM public.historical_conversation_canonical_counts WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, job.Scope.Job, k.Scope[:], k.Event[:]).Scan(&n, &wire); e != nil {
		t.Fatal(e)
	}
	originalLength := len(wire)
	v, e := openHistoricalConversationCanonicalCounts(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q, k, n, wire)
	if e != nil {
		t.Fatal(e)
	}
	v.Prompts--
	v.Responses++
	_, wire, e = sealHistoricalConversationCanonicalCounts(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q, n, v)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.admin.Exec(ctx, `UPDATE public.historical_conversation_canonical_counts SET fact_cipher=$5 WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, job.Scope.Job, k.Scope[:], k.Event[:], wire); e != nil {
		t.Fatal(e)
	}
	if _, e = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET used_bytes=used_bytes+$3 WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job, len(wire)-originalLength); e != nil {
		t.Fatal(e)
	}
	for range 8 {
		before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
		_, e = s.advanceHistoricalConversationMembers(ctx, claimed, p.a.config.RuntimeRole, historicalAuditWorkerRing(t))
		if e != nil {
			if e != errHistoricalArtifactEvidence {
				t.Fatal("unexpected member integrity refusal", e)
			}
			after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
			if before.Checkpoint != after.Checkpoint || before.Used != after.Used || !bytes.Equal(before.Cursor, after.Cursor) {
				t.Fatal("inconsistent counters committed partial frame")
			}
			if _, e = s.advanceHistoricalConversationOutputSort(ctx, claimed, p.a.config.RuntimeRole, historicalAuditWorkerRing(t), "headers"); e == nil {
				t.Fatal("headers started with incomplete counter proof")
			}
			return
		}
	}
	t.Fatal("member index accepted inconsistent canonical counts")
}

func TestHistoricalConversationMembersMissingCanonicalHeaderRefuses(t *testing.T) {
	p, s, q, claimed := historicalMembersFixture(t)
	ctx := context.Background()
	historicalFinishMembers(t, p, s, claimed)
	job := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	c, e := newHistoricalConversationMemberCodec(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q)
	if e != nil {
		t.Fatal(e)
	}
	defer c.clear()
	k, e := historicalConversationRawGroupAddress(c.output.raw, historicalConversationScope{p.device, "browser", "synthetic", "chatgpt.com"}, "conv:navigation-only")
	if e != nil {
		t.Fatal(e)
	}
	if tag, e := p.admin.Exec(ctx, `DELETE FROM public.historical_conversation_canonical_counts WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, job.Scope.Job, k.Scope[:], k.Event[:]); e != nil || tag.RowsAffected() != 1 {
		t.Fatal("missing canonical setup", e)
	}
	if _, e = s.advanceHistoricalConversationOutputSort(ctx, claimed, p.a.config.RuntimeRole, historicalAuditWorkerRing(t), "headers"); e != errHistoricalArtifactEvidence {
		t.Fatal("whole missing canonical group silently omitted", e)
	}
	after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if job.Checkpoint != after.Checkpoint || job.Used != after.Used || !bytes.Equal(job.Cursor, after.Cursor) {
		t.Fatal("missing canonical header committed")
	}
}

func TestHistoricalConversationMembersMissingOrdinalRefuses(t *testing.T) {
	p, s, q, claimed := historicalMembersFixture(t)
	ctx := context.Background()
	historicalFinishMembers(t, p, s, claimed)
	job := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	c, e := newHistoricalConversationMemberCodec(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q)
	if e != nil {
		t.Fatal(e)
	}
	defer c.clear()
	group, e := historicalConversationRawGroupAddress(c.output.raw, historicalConversationScope{p.device, "browser", "synthetic", "chatgpt.com"}, "conv:counts-thread")
	if e != nil {
		t.Fatal(e)
	}
	k, e := historicalConversationMemberAddress(group, 2)
	if e != nil {
		t.Fatal(e)
	}
	if tag, e := p.admin.Exec(ctx, `DELETE FROM public.historical_conversation_members WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, job.Scope.Job, k.Scope[:], k.Event[:]); e != nil || tag.RowsAffected() != 1 {
		t.Fatal("missing ordinal setup", e)
	}
	tx, e := s.begin(ctx, p.org)
	if e != nil {
		t.Fatal(e)
	}
	defer rollbackReadmodelWork(tx)
	if items, e := c.read(ctx, tx, job, group, 0, 128); e != errHistoricalArtifactEvidence || len(items) != 0 {
		t.Fatal("member reader skipped missing ordinal", e)
	}
	if _, e = c.read(ctx, tx, job, group, 0, 129); e == nil {
		t.Fatal("member reader accepted over128rows")
	}
}
