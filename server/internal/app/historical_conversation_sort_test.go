package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"
)

func historicalSortFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery, historicalJob, []historicalConversationRawGroup) {
	t.Helper()
	ctx := context.Background()
	p, s, q, claimed := historicalDLPRollupFixture(t)
	if e := initializeHistoricalConversationSortRuns(ctx, p.admin, p.a.config.RuntimeRole); e != nil {
		t.Fatal(e)
	}
	if _, e := s.advanceHistoricalConversationSort(ctx, claimed, p.a.config.RuntimeRole, historicalAuditWorkerRing(t)); e == nil {
		t.Fatal("sort accepted incomplete DLP rollup")
	}
	for range 4 {
		w, e := s.advanceHistoricalConversationDLPRollup(ctx, claimed, p.a.config.RuntimeRole, historicalAuditWorkerRing(t))
		if e != nil {
			t.Fatal(e)
		}
		if w.ScanComplete {
			break
		}
	}
	job := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	key, e := historicalConversationRawGroupRoot(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(key)
	scope := historicalConversationScope{p.device, "browser", "synthetic", "synthetic.invalid"}
	var charge int64
	for i := 0; i < 300; i++ {
		v := historicalConversationRawGroup{Scope: scope, Key: fmt.Sprintf("conv:sort-%03d", 299-i), FirstAt: q.From.Add(time.Duration(i%7) * time.Minute), HasMessages: i%3 != 0}
		k, e := historicalConversationRawGroupAddress(key, scope, v.Key)
		if e != nil {
			t.Fatal(e)
		}
		v.ScopeToken = k.Scope
		k, wire, e := sealHistoricalConversationRawGroup(time.Now(), key, job.Scope, job.Checkpoint, v)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = p.admin.Exec(ctx, `INSERT INTO public.historical_conversation_raw_groups(organization_id,job_id,scope_token,event_token,checkpoint_index,fact_cipher) VALUES($1,$2,$3,$4,$5,$6)`, p.org, job.Scope.Job, k.Scope[:], k.Event[:], int64(job.Checkpoint), wire); e != nil {
			t.Fatal(e)
		}
		charge += int64(len(wire) + historicalConversationFactCharge)
	}
	if _, e = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET used_bytes=used_bytes+$3 WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job, charge); e != nil {
		t.Fatal(e)
	}
	job = contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	tx, e := s.begin(ctx, p.org)
	if e != nil {
		t.Fatal(e)
	}
	defer rollbackReadmodelWork(tx)
	var expected []historicalConversationRawGroup
	var after historicalConversationFactTokens
	for range 4 {
		items, next, e := historicalConversationSortRawBatch(ctx, tx, job, time.Now(), bytes.Repeat([]byte{71}, 32), after)
		if e != nil {
			t.Fatal(e)
		}
		expected = append(expected, items...)
		after = next
		if len(items) < 128 {
			break
		}
	}
	if len(expected) != 301 {
		t.Fatal("sort source population", len(expected))
	}
	slices.SortFunc(expected, historicalConversationRawGroupCompare)
	return p, s, q, claimed, expected
}

func historicalSortProgress(t *testing.T, s *historicalJobStore, p *projectionFixture, q historicalQuery, claimed historicalJob) (historicalJob, historicalConversationSortProgress) {
	t.Helper()
	job := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	wire, e := openHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), scope, job.Cursor)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(wire)
	progress, e := decodeHistoricalConversationSortProgress(wire, q)
	if e != nil {
		t.Fatal(e)
	}
	return job, progress
}

func TestHistoricalConversationSortCipherAndMerge(t *testing.T) {
	now, root, job := historicalArtifactFixture()
	job.Purpose, job.Index = "request", 0
	scope := historicalConversationScope{historicalTestID(63000), "browser", "synthetic", "synthetic.invalid"}
	key, e := historicalConversationRawGroupRoot(now, root, job)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(key)
	groups := make([]historicalConversationRawGroup, 128)
	for i := range groups {
		v := historicalConversationRawGroup{Scope: scope, Key: fmt.Sprintf("conv:%03d", i), FirstAt: now, HasMessages: true}
		k, e := historicalConversationRawGroupAddress(key, scope, v.Key)
		if e != nil {
			t.Fatal(e)
		}
		v.ScopeToken = k.Scope
		groups[i] = v
	}
	pos := historicalConversationSortPosition{1, 2, 3}
	wire, e := sealHistoricalConversationSort(now, root, job, pos, 7, groups[0])
	if e != nil {
		t.Fatal(e)
	}
	got, e := openHistoricalConversationSort(now, root, job, pos, 7, wire)
	if e != nil || !reflect.DeepEqual(got, groups[0]) {
		t.Fatal("sort ciphertext roundtrip", e)
	}
	for _, bad := range []historicalConversationSortPosition{{0, 2, 3}, {1, 3, 3}, {1, 2, 4}} {
		if _, e = openHistoricalConversationSort(now, root, job, bad, 7, wire); e == nil {
			t.Fatal("sort position substitution")
		}
	}
	if _, e = openHistoricalConversationSort(now, root, job, pos, 8, wire); e == nil {
		t.Fatal("sort checkpoint substitution")
	}
	var left, right []historicalConversationRawGroup
	for i, v := range groups {
		if i%2 == 0 {
			left = append(left, v)
		} else {
			right = append(right, v)
		}
	}
	out, a, b, e := mergeHistoricalConversationSortHeads(left, right, nil)
	if e != nil || a != 32 || b != 32 || !reflect.DeepEqual(out, groups[:64]) {
		t.Fatal("bounded merge first block", a, b, e)
	}
	out, a, b, e = mergeHistoricalConversationSortHeads(left[a:], right[b:], &groups[63])
	if e != nil || a != 32 || b != 32 || !reflect.DeepEqual(out, groups[64:]) {
		t.Fatal("bounded merge continuation", e)
	}
	if _, _, _, e = mergeHistoricalConversationSortHeads(groups[:2], groups[:2], nil); e == nil {
		t.Fatal("duplicate sort groups accepted")
	}
	if _, _, _, e = mergeHistoricalConversationSortHeads(groups[:65], nil, nil); e == nil {
		t.Fatal("unbounded merge input accepted")
	}
	q := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now}
	end := historicalUTCDay(q.Until)
	if end.Before(q.Until) {
		end = end.Add(24 * time.Hour)
	}
	p := historicalConversationSortProgress{Phase: "conversation-sort-v1", Selected: historicalEventCursor{Day: end, Done: true}, Stage: "runs", Width: 128}
	encoded, _ := json.Marshal(p)
	if _, e = decodeHistoricalConversationSortProgress(encoded, q); e != nil {
		t.Fatal(e)
	}
	p.Width = 129
	encoded, _ = json.Marshal(p)
	if _, e = decodeHistoricalConversationSortProgress(encoded, q); e == nil {
		t.Fatal("invalid sort width")
	}
}

func TestHistoricalConversationSortPersistsOrderResumeAndCleanup(t *testing.T) {
	p, s, q, claimed, expected := historicalSortFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	done := false
	replaced := false
	for range 32 {
		w, e := s.advanceHistoricalConversationSort(ctx, claimed, p.a.config.RuntimeRole, ring)
		if e != nil || w.Scanned > 128 || w.Stored > 128 {
			t.Fatal(w, e)
		}
		job, progress := historicalSortProgress(t, s, p, q, claimed)
		if progress.Stage == "merge" && !replaced {
			if _, e = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job); e != nil {
				t.Fatal(e)
			}
			next, e := s.claim(ctx, p.org, historicalTestID(63001))
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.advanceHistoricalConversationSort(ctx, claimed, p.a.config.RuntimeRole, ring); e == nil {
				t.Fatal("stale sort lease accepted")
			}
			claimed = next
			replaced = true
		}
		if w.ScanComplete {
			done = true
			break
		}
	}
	if !done || !replaced {
		t.Fatal("external merge sort did not complete")
	}
	job, progress := historicalSortProgress(t, s, p, q, claimed)
	if progress.Pass != 2 || progress.Total != 301 || job.State != "running" || job.Pages != 0 {
		t.Fatal("wrong sort final state", progress)
	}
	tx, e := s.begin(ctx, p.org)
	if e != nil {
		t.Fatal(e)
	}
	var got []historicalConversationRawGroup
	for offset := uint64(0); offset < progress.Total; {
		items, _, e := historicalConversationSortRun(ctx, tx, job, time.Now(), bytes.Repeat([]byte{71}, 32), progress.Pass, 0, offset, min(uint64(64), progress.Total-offset))
		if e != nil {
			t.Fatal(e)
		}
		got = append(got, items...)
		offset += uint64(len(items))
	}
	rollbackReadmodelWork(tx)
	if !reflect.DeepEqual(got, expected) {
		t.Fatal("external sort changed chronology or C key tie order")
	}
	var n int
	if e = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_sort_runs WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job).Scan(&n); e != nil || n != 301 {
		t.Fatal("consumed runs retained", n, e)
	}
	before := job
	if w, e := s.advanceHistoricalConversationSort(ctx, claimed, p.a.config.RuntimeRole, ring); e != nil || !w.ScanComplete || w.Stored != 0 {
		t.Fatal("sort replay", w, e)
	}
	job = contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if before.Used != job.Used || before.Checkpoint != job.Checkpoint {
		t.Fatal("sort replay charged twice")
	}
	var charge int64
	if e = p.admin.QueryRow(ctx, `SELECT (SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_context_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_links WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_raw_groups WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_counts WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_dlp_events WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_sort_runs WHERE organization_id=$1 AND job_id=$2)`, p.org, job.Scope.Job).Scan(&charge); e != nil {
		t.Fatal(e)
	}
	if job.Used != charge+int64(len(job.Request)+len(job.Cursor)) {
		t.Fatal("sort quota charge mismatch")
	}
	complete := false
	previous := 301
	for range 64 {
		ended, e := s.cleanup(ctx, p.org, job.Scope.Job, job.Scope.Actor, true)
		if e != nil {
			t.Fatal(e)
		}
		if e = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_sort_runs WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job).Scan(&n); e != nil {
			t.Fatal(e)
		}
		if previous-n > 32 || ended && n != 0 {
			t.Fatal("unbounded sort cleanup")
		}
		previous = n
		if ended {
			complete = true
			break
		}
	}
	if !complete {
		t.Fatal("sort cleanup unfinished")
	}
	if n, _ := historicalBudget(t, s, p.org); n != 0 {
		t.Fatal("sort reservation leaked")
	}
}

func TestHistoricalConversationSortQuotaAndAuthority(t *testing.T) {
	p, s, _, claimed, _ := historicalSortFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if _, e := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=used_bytes WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); e != nil {
		t.Fatal(e)
	}
	if _, e := s.advanceHistoricalConversationSort(ctx, claimed, p.a.config.RuntimeRole, ring); e != errHistoricalJobQuota {
		t.Fatal("sort quota not refused", e)
	}
	after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	var n int
	if e := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_sort_runs WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job).Scan(&n); e != nil || n != 0 {
		t.Fatal("partial sort run", n, e)
	}
	if before.Checkpoint != after.Checkpoint || before.Used != after.Used || !bytes.Equal(before.Cursor, after.Cursor) {
		t.Fatal("sort quota changed checkpoint")
	}
	if _, e := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job, before.Reserved); e != nil {
		t.Fatal(e)
	}
	api, e := tenantTx(ctx, p.a.db, p.org)
	if e != nil {
		t.Fatal(e)
	}
	if e = requireHistoricalErasureInvalidation(ctx, api); e != nil {
		t.Fatal("intact sort erasure refused", e)
	}
	rollbackReadmodelWork(api)
	api, e = tenantTx(ctx, p.a.db, p.org)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = api.Exec(ctx, `SELECT fact_cipher FROM public.historical_conversation_sort_runs`); e == nil {
		t.Fatal("API role can read encrypted sort rows")
	}
	rollbackReadmodelWork(api)
	if _, e := p.admin.Exec(ctx, `GRANT SELECT ON public.historical_conversation_sort_runs TO `+p.a.config.RuntimeRole); e != nil {
		t.Fatal(e)
	}
	if _, e := s.advanceHistoricalConversationSort(ctx, claimed, p.a.config.RuntimeRole, ring); e == nil {
		t.Fatal("sort exposed storage accepted")
	}
	if e := initializeHistoricalConversationSortRuns(ctx, p.admin, p.a.config.RuntimeRole); e == nil {
		t.Fatal("initializer accepted weakened sort ACL")
	}
	api, e = tenantTx(ctx, p.a.db, p.org)
	if e != nil {
		t.Fatal(e)
	}
	defer rollbackReadmodelWork(api)
	if e = requireHistoricalErasureInvalidation(ctx, api); e == nil {
		t.Fatal("exposed sort erasure accepted")
	}
}

func TestHistoricalConversationSortMissingRunRefuses(t *testing.T) {
	p, s, q, claimed, _ := historicalSortFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	for range 3 {
		if _, e := s.advanceHistoricalConversationSort(ctx, claimed, p.a.config.RuntimeRole, ring); e != nil {
			t.Fatal(e)
		}
	}
	before, progress := historicalSortProgress(t, s, p, q, claimed)
	if progress.Stage != "merge" {
		t.Fatal("missing-run test not merging")
	}
	k := (historicalConversationSortPosition{0, 0, 1}).tokens()
	if tag, e := p.admin.Exec(ctx, `DELETE FROM public.historical_conversation_sort_runs WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, before.Scope.Job, k.Scope[:], k.Event[:]); e != nil || tag.RowsAffected() != 1 {
		t.Fatal("missing run setup", e)
	}
	if _, e := s.advanceHistoricalConversationSort(ctx, claimed, p.a.config.RuntimeRole, ring); e == nil {
		t.Fatal("missing encrypted run row accepted")
	}
	after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if before.Checkpoint != after.Checkpoint || before.Used != after.Used || !bytes.Equal(before.Cursor, after.Cursor) {
		t.Fatal("missing sort row advanced progress")
	}
}
