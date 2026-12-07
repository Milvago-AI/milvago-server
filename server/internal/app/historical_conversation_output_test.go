package app

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func historicalOutputFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery, historicalJob) {
	t.Helper()
	p, s, q, job := historicalCanonicalFixture(t)
	historicalCanonicalFinishAliases(t, p, s, job)
	for range 4 {
		w, e := s.advanceHistoricalConversationCanonical(context.Background(), job, p.a.config.RuntimeRole, historicalAuditWorkerRing(t))
		if e != nil {
			t.Fatal(e)
		}
		if w.ScanComplete {
			return p, s, q, job
		}
	}
	t.Fatal("canonical prerequisite unfinished")
	return nil, nil, q, job
}

func historicalOutputMember(t *testing.T, c *historicalConversationOutputCodec, f historicalConversationFact, key string, counted bool) historicalConversationOutputRow {
	t.Helper()
	scope := historicalConversationScope{f.Device, f.Source, f.Tool, f.Provider}
	group, e := historicalConversationRawGroupAddress(c.raw, scope, key)
	if e != nil {
		t.Fatal(e)
	}
	return historicalConversationOutputRow{Group: group, Member: &historicalConversationMember{Fact: f, Key: key, Counted: counted}}
}

func TestHistoricalConversationOutputCipherOrderAndCursorBounds(t *testing.T) {
	now, root, job := historicalArtifactFixture()
	job.Purpose, job.Index = "request", 0
	q := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now}
	members, e := newHistoricalConversationOutputCodec(now, root, job, q, "members")
	if e != nil {
		t.Fatal(e)
	}
	defer members.clear()
	headers, e := newHistoricalConversationOutputCodec(now, root, job, q, "headers")
	if e != nil {
		t.Fatal(e)
	}
	defer headers.clear()
	f := historicalConversationFact{ID: historicalTestID(70000), Device: historicalTestID(71000), At: now.Add(-time.Minute), Kind: "prompt", Source: "browser", Tool: "synthetic", Provider: "synthetic.invalid", Characters: 1}
	v := historicalOutputMember(t, members, f, "conv:synthetic", true)
	pos := historicalConversationSortPosition{1, 2, 3}
	wire, e := members.seal(pos, 7, v)
	if e != nil {
		t.Fatal(e)
	}
	got, e := members.open(pos, 7, wire)
	if e != nil || !reflect.DeepEqual(got, v) {
		t.Fatal("output member roundtrip", e)
	}
	if _, e = headers.open(pos, 7, wire); e == nil {
		t.Fatal("membership ciphertext accepted as header")
	}
	for _, p := range []historicalConversationSortPosition{{1, 3, 3}, {1, 2, 4}, {2, 2, 3}} {
		if _, e = members.open(p, 7, wire); e == nil {
			t.Fatal("output position substitution")
		}
	}
	if _, e = members.open(pos, 8, wire); e == nil {
		t.Fatal("output checkpoint substitution")
	}
	bad := v
	bad.Group.Event[0] ^= 1
	if _, e = members.seal(pos, 7, bad); e == nil {
		t.Fatal("foreign canonical group accepted")
	}
	bad = v
	bad.Member = &historicalConversationMember{Fact: f, Key: "conv:synthetic", Counted: false}
	if members.valid(bad) {
		t.Fatal("positive prompt classified attachment-only")
	}
	rows := make([]historicalConversationOutputRow, 128)
	var left, right []historicalConversationOutputRow
	for i := range rows {
		copy := f
		copy.ID = historicalTestID(70000 + 127 - i)
		rows[i] = historicalOutputMember(t, members, copy, "conv:synthetic", true)
		if i%2 == 0 {
			left = append(left, rows[i])
		} else {
			right = append(right, rows[i])
		}
	}
	out, a, b, e := members.merge(left, right, nil)
	if e != nil || a != 32 || b != 32 || !reflect.DeepEqual(out, rows[:64]) {
		t.Fatal("member merge not newest first", e)
	}
	last := out[len(out)-1].order("members")
	out, _, _, e = members.merge(left[a:], right[b:], &last)
	if e != nil || !reflect.DeepEqual(out, rows[64:]) {
		t.Fatal("member merge continuation", e)
	}
	if _, _, _, e = members.merge(rows[:65], nil, nil); e == nil {
		t.Fatal("unbounded output merge")
	}
	if _, _, _, e = members.merge(rows[:2], rows[:2], nil); e == nil {
		t.Fatal("duplicate output rows")
	}
	counts := historicalConversationCountsFromFact(historicalConversationResolvedFact{Fact: f, InitialKey: "conv:synthetic"}, v.Group.Scope)
	header := historicalConversationOutputRow{Group: v.Group, Header: &counts}
	wire, e = headers.seal(pos, 7, header)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = headers.open(pos, 7, wire); e != nil {
		t.Fatal("header codec", e)
	}
	later := counts
	copy := *counts.Last
	copy.At = copy.At.Add(time.Second)
	later.Last = &copy
	late := historicalConversationOutputRow{Group: v.Group, Header: &later}
	if headers.compare(late, header) >= 0 || headers.compare(header, late) <= 0 {
		t.Fatal("headers not latest first")
	}
	witness := header.order("headers")
	witness.Key = "conv:" + strings.Repeat("<", 200)
	encoded, e := json.Marshal(witness)
	if e != nil || len(encoded) > 2048 || bytes.Contains(encoded, []byte("model")) || bytes.Contains(encoded, []byte("tool")) {
		t.Fatal("comparison witness contains whole metadata")
	}
	end := historicalUTCDay(q.Until)
	if end.Before(q.Until) {
		end = end.Add(24 * time.Hour)
	}
	progress := historicalConversationOutputSortProgress{Kind: "headers", Phase: "conversation-output-sort-v1", Selected: historicalEventCursor{Day: end, Done: true}, Stage: "merge", Total: 129, Expected: 129, Earliest: f.At, Width: 128, Left: 1, Written: 1, Last: &witness}
	encoded, e = json.Marshal(progress)
	if e != nil || len(encoded) > 8192 {
		t.Fatal("unbounded comparison cursor")
	}
	if _, e = decodeHistoricalConversationOutputSortProgress(encoded, q); e != nil {
		t.Fatal("valid output witness rejected", e)
	}
	progress.Kind = "unknown"
	encoded, _ = json.Marshal(progress)
	if _, e = decodeHistoricalConversationOutputSortProgress(encoded, q); e == nil {
		t.Fatal("unknown output profile accepted")
	}
}

func TestHistoricalConversationOutputMembersPersistResumeAndCleanup(t *testing.T) {
	p, s, q, claimed := historicalOutputFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	if _, e := s.advanceHistoricalConversationOutputSort(ctx, claimed, p.a.config.RuntimeRole, ring, "headers"); e == nil {
		t.Fatal("headers started before membership proof exists")
	}
	done, replaced := false, false
	for range 12 {
		w, e := s.advanceHistoricalConversationOutputSort(ctx, claimed, p.a.config.RuntimeRole, ring, "members")
		if e != nil || w.Scanned > 128 || w.Stored > 128 {
			t.Fatal(w, e)
		}
		if !replaced {
			if _, e = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); e != nil {
				t.Fatal(e)
			}
			next, e := s.claim(ctx, p.org, historicalTestID(72000))
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.advanceHistoricalConversationOutputSort(ctx, claimed, p.a.config.RuntimeRole, ring, "members"); e == nil {
				t.Fatal("old output lease accepted")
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
		t.Fatal("output external sort did not finish")
	}
	job := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	wire, e := openHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), scope, job.Cursor)
	if e != nil {
		t.Fatal(e)
	}
	progress, e := decodeHistoricalConversationOutputSortProgress(wire, q)
	clear(wire)
	if e != nil || progress.Total != 136 || progress.Pass != 1 || progress.Kind != "members" || progress.Stage != "done" {
		t.Fatal("output final progress", progress, e)
	}
	codec, e := newHistoricalConversationOutputCodec(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q, "members")
	if e != nil {
		t.Fatal(e)
	}
	defer codec.clear()
	tx, e := s.begin(ctx, p.org)
	if e != nil {
		t.Fatal(e)
	}
	seen := map[string]bool{}
	byGroup := map[string]int{}
	counted, attachments := 0, 0
	var previous *historicalConversationMember
	var previousGroup historicalConversationFactTokens
	for offset := uint64(0); offset < progress.Total; {
		items, _, e := codec.readRun(ctx, tx, job, progress.Pass, 0, offset, min(uint64(64), progress.Total-offset))
		if e != nil {
			t.Fatal(e)
		}
		for _, row := range items {
			m := row.Member
			f := m.Fact
			if seen[f.ID] || f.At.Before(q.From) || !f.At.Before(q.Until) || f.Provider != "chatgpt.com" {
				t.Fatal("foreign, context or duplicate member")
			}
			seen[f.ID] = true
			byGroup[m.Key]++
			if previous != nil && previousGroup == row.Group && (previous.Fact.At.Before(f.At) || previous.Fact.At.Equal(f.At) && previous.Fact.ID <= f.ID) {
				t.Fatal("member chronology not descending")
			}
			if m.Counted {
				counted++
			} else {
				attachments++
				if f.ID != historicalTestID(55003) {
					t.Fatal("wrong attachment-only member")
				}
			}
			if f.ID == historicalTestID(64000) && m.Key != "conv:canonical-thread" {
				t.Fatal("opening member missed canonical alias")
			}
			copy := *m
			previous = &copy
			previousGroup = row.Group
		}
		offset += uint64(len(items))
	}
	rollbackReadmodelWork(tx)
	if len(seen) != 136 || counted != 135 || attachments != 1 || byGroup["conv:counts-thread"] != 133 || byGroup["conv:canonical-thread"] != 2 || byGroup["conv:navigation-only"] != 1 {
		t.Fatal("member population not exact", len(seen), counted, attachments, byGroup)
	}
	if job.Pages != 0 || job.State != "running" {
		t.Fatal("sorted membership published as result")
	}
	before := job
	if w, e := s.advanceHistoricalConversationOutputSort(ctx, claimed, p.a.config.RuntimeRole, ring, "members"); e != nil || !w.ScanComplete || w.Stored != 0 {
		t.Fatal("output replay", e)
	}
	job = contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if before.Used != job.Used || before.Checkpoint != job.Checkpoint {
		t.Fatal("output replay charged again")
	}
	previousRows, charge := historicalCanonicalPrivateRows(t, p, job)
	if job.Used != charge+int64(len(job.Request)+len(job.Cursor)) {
		t.Fatal("output quota not exact")
	}
	complete := false
	for range 64 {
		ended, e := s.cleanup(ctx, p.org, job.Scope.Job, job.Scope.Actor, true)
		if e != nil {
			t.Fatal(e)
		}
		n, _ := historicalCanonicalPrivateRows(t, p, job)
		if previousRows-n > 32 || ended && n != 0 {
			t.Fatal("output GC not globally bounded")
		}
		previousRows = n
		if ended {
			complete = true
			break
		}
	}
	if !complete {
		t.Fatal("output GC unfinished")
	}
}

func TestHistoricalConversationOutputQuotaAndAuthority(t *testing.T) {
	p, s, _, claimed := historicalOutputFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if _, e := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=used_bytes WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); e != nil {
		t.Fatal(e)
	}
	if _, e := s.advanceHistoricalConversationOutputSort(ctx, claimed, p.a.config.RuntimeRole, ring, "members"); e != errHistoricalJobQuota {
		t.Fatal("output quota not refused", e)
	}
	after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	var n int
	if e := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_sort_runs WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job).Scan(&n); e != nil || n != 0 {
		t.Fatal("partial output sort writes", n, e)
	}
	if before.Checkpoint != after.Checkpoint || before.Used != after.Used || !bytes.Equal(before.Cursor, after.Cursor) {
		t.Fatal("quota changed output progress")
	}
	if _, e := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job, before.Reserved); e != nil {
		t.Fatal(e)
	}
	if _, e := p.admin.Exec(ctx, `GRANT SELECT ON public.historical_conversation_sort_runs TO `+p.a.config.RuntimeRole); e != nil {
		t.Fatal(e)
	}
	if _, e := s.advanceHistoricalConversationOutputSort(ctx, claimed, p.a.config.RuntimeRole, ring, "members"); e == nil {
		t.Fatal("exposed output storage accepted")
	}
}

func TestHistoricalConversationOutputMissingAliasRefuses(t *testing.T) {
	p, s, _, claimed := historicalOutputFixture(t)
	ctx := context.Background()
	before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	raw, e := historicalConversationRawGroupRoot(time.Now(), bytes.Repeat([]byte{71}, 32), before.Scope)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	k, e := historicalConversationRawGroupAddress(raw, historicalConversationScope{p.device, "browser", "synthetic", "chatgpt.com"}, "conv:counts-thread")
	if e != nil {
		t.Fatal(e)
	}
	if tag, e := p.admin.Exec(ctx, `DELETE FROM public.historical_conversation_aliases WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, before.Scope.Job, k.Scope[:], k.Event[:]); e != nil || tag.RowsAffected() != 1 {
		t.Fatal("missing membership alias setup", e)
	}
	if _, e = s.advanceHistoricalConversationOutputSort(ctx, claimed, p.a.config.RuntimeRole, historicalAuditWorkerRing(t), "members"); e == nil {
		t.Fatal("missing member alias ignored")
	}
	after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if before.Checkpoint != after.Checkpoint || before.Used != after.Used || !bytes.Equal(before.Cursor, after.Cursor) {
		t.Fatal("missing alias advanced output cursor")
	}
}
