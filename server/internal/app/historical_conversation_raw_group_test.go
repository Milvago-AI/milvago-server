package app

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func historicalRawGroupFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalJob) {
	t.Helper()
	p, s, _, job := historicalLinkFixture(t)
	ctx := context.Background()
	done := false
	for range 16 {
		w, e := s.advanceHistoricalConversationLinks(ctx, job, p.a.config.RuntimeRole, historicalAuditWorkerRing(t))
		if e != nil {
			t.Fatal(e)
		}
		if w.ScanComplete {
			done = true
			break
		}
	}
	if !done {
		t.Fatal("link stage incomplete")
	}
	for range 2 {
		if e := initializeHistoricalConversationRawGroups(ctx, p.admin, p.a.config.RuntimeRole); e != nil {
			t.Fatal(e)
		}
	}
	return p, s, job
}

func TestHistoricalConversationRawGroupCipherAndMerge(t *testing.T) {
	now, root, job := historicalArtifactFixture()
	job.Purpose = "request"
	job.Index = 0
	key, err := historicalConversationRawGroupRoot(now, root, job)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	v := historicalConversationRawGroup{Scope: historicalConversationScope{historicalTestID(53000), "browser", "synthetic", "synthetic.invalid"}, Key: "conv:synthetic", FirstAt: now.Add(-time.Minute)}
	v.ScopeToken[0] = 1
	tokens, err := historicalConversationRawGroupTokens(key, v)
	if err != nil {
		t.Fatal(err)
	}
	v.ScopeToken = tokens.Scope
	_, wire, err := sealHistoricalConversationRawGroup(now, key, job, 1, v)
	if err != nil {
		t.Fatal(err)
	}
	got, err := openHistoricalConversationRawGroup(now, key, job, tokens, 1, wire)
	if err != nil || got != v {
		t.Fatal("group roundtrip", err)
	}
	other := v
	other.FirstAt = now.Add(-time.Hour)
	other.HasMessages = true
	a, err := mergeHistoricalConversationRawGroup(v, other)
	if err != nil {
		t.Fatal(err)
	}
	b, err := mergeHistoricalConversationRawGroup(other, v)
	if err != nil || a != b || !a.FirstAt.Equal(other.FirstAt) || !a.HasMessages {
		t.Fatal("group fold changed with order")
	}
	other.ScopeToken[0] ^= 1
	if _, _, err = sealHistoricalConversationRawGroup(now, key, job, 1, other); err == nil {
		t.Fatal("incorrect scope token accepted")
	}
	if _, err = mergeHistoricalConversationRawGroup(v, other); err == nil {
		t.Fatal("foreign group merged")
	}
	if _, err = openHistoricalConversationRawGroup(now, root, job, tokens, 1, wire); err == nil {
		t.Fatal("different key domain accepted")
	}
	if _, err = openHistoricalConversationRawGroup(now, key, job, tokens, 2, wire); err == nil {
		t.Fatal("checkpoint substitution accepted")
	}
}

func TestHistoricalConversationRawGroupsPersistMinimaResumeAndCleanup(t *testing.T) {
	p, s, claimed := historicalRawGroupFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	done, replaced := false, false
	scanned := 0
	for range 16 {
		w, e := s.advanceHistoricalConversationRawGroups(ctx, claimed, p.a.config.RuntimeRole, ring)
		if e != nil || w.Scanned > 128 || w.Stored > 128 {
			t.Fatal(w, e)
		}
		scanned += w.Scanned
		if !replaced {
			if _, e = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); e != nil {
				t.Fatal(e)
			}
			next, e := s.claim(ctx, p.org, historicalTestID(53001))
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.advanceHistoricalConversationRawGroups(ctx, claimed, p.a.config.RuntimeRole, ring); e == nil {
				t.Fatal("old lease accepted")
			}
			claimed = next
			replaced = true
		}
		if w.ScanComplete {
			done = true
			break
		}
	}
	if !done || scanned != 411 {
		t.Fatal("context not aggregated exactly once", scanned)
	}
	job := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if job.Pages != 0 || job.State != "running" {
		t.Fatal("private groups published")
	}
	root := bytes.Repeat([]byte{71}, 32)
	key, err := historicalConversationRawGroupRoot(time.Now(), root, job.Scope)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	tx, err := s.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	rows, err := tx.Query(ctx, `SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_raw_groups WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job)
	if err != nil {
		t.Fatal(err)
	}
	count, main := 0, 0
	var charge int64
	for rows.Next() {
		var a, b, cipher []byte
		var n uint32
		if err = rows.Scan(&a, &b, &n, &cipher); err != nil {
			t.Fatal(err)
		}
		if n > job.Checkpoint {
			t.Fatal("uncommitted group")
		}
		v, e := openHistoricalConversationRawGroup(time.Now(), key, job.Scope, historicalConversationFactTokens{[32]byte(a), [32]byte(b)}, n, cipher)
		if e != nil {
			t.Fatal(e)
		}
		if !v.HasMessages {
			t.Fatal("standalone prompt excluded")
		}
		if v.Key == "conv:a-before" {
			main++
			if !v.FirstAt.Equal(job.Query.From.Add(-time.Hour)) {
				t.Fatal("retained minimum missing", v.FirstAt)
			}
		}
		if v.Key == "conv:0-late" {
			t.Fatal("late fact entered grouping")
		}
		count++
		charge += int64(len(cipher) + historicalConversationFactCharge)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	rollbackReadmodelWork(tx)
	if count != 142 || main != 1 {
		t.Fatal("wrong raw group count", count, main)
	}
	var priorCharge int64
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_context_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_links WHERE organization_id=$1 AND job_id=$2)`, p.org, job.Scope.Job).Scan(&priorCharge); err != nil {
		t.Fatal(err)
	}
	if job.Used != priorCharge+charge+int64(len(job.Request)+len(job.Cursor)) {
		t.Fatal("group quota not exact")
	}
	if w, e := s.advanceHistoricalConversationRawGroups(ctx, claimed, p.a.config.RuntimeRole, ring); e != nil || !w.ScanComplete || w.Scanned != 0 {
		t.Fatal("completed group replay", w, e)
	}
	previous := 1104
	collected := false
	for range 64 {
		ended, e := s.cleanup(ctx, p.org, job.Scope.Job, job.Scope.Actor, true)
		if e != nil {
			t.Fatal(e)
		}
		var n int
		if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT count(*) FROM public.historical_conversation_context_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT count(*) FROM public.historical_conversation_links WHERE organization_id=$1 AND job_id=$2)+(SELECT count(*) FROM public.historical_conversation_raw_groups WHERE organization_id=$1 AND job_id=$2)`, p.org, job.Scope.Job).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if previous-n > 32 || ended && n != 0 {
			t.Fatal("unbounded or premature group cleanup", previous, n)
		}
		previous = n
		if ended {
			collected = true
			break
		}
	}
	if !collected {
		t.Fatal("group cleanup incomplete")
	}
	if jobs, _ := historicalBudget(t, s, p.org); jobs != 0 {
		t.Fatal("group reservation leaked")
	}
}

func TestHistoricalConversationRawGroupsQuotaAndAuthority(t *testing.T) {
	p, s, claimed := historicalRawGroupFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if _, err := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=used_bytes WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); err != nil {
		t.Fatal(err)
	}
	if _, err := s.advanceHistoricalConversationRawGroups(ctx, claimed, p.a.config.RuntimeRole, ring); err != errHistoricalJobQuota {
		t.Fatal("missing group quota refusal", err)
	}
	after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	var n int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_raw_groups WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 || before.Checkpoint != after.Checkpoint || before.Used != after.Used || !bytes.Equal(before.Cursor, after.Cursor) {
		t.Fatal("quota failure changed grouping")
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job, before.Reserved); err != nil {
		t.Fatal(err)
	}
	if w, e := s.advanceHistoricalConversationRawGroups(ctx, claimed, p.a.config.RuntimeRole, ring); e != nil || w.Scanned != 128 {
		t.Fatal("group retry", w, e)
	}
	api, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	err = requireHistoricalErasureInvalidation(ctx, api)
	rollbackReadmodelWork(api)
	if err != nil {
		t.Fatal("intact group erasure refused", err)
	}
	api, err = tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	err = api.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_raw_groups`).Scan(&n)
	rollbackReadmodelWork(api)
	if err == nil {
		t.Fatal("API read raw groups")
	}
	if _, err = p.admin.Exec(ctx, `GRANT SELECT ON public.historical_conversation_raw_groups TO `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = initializeHistoricalConversationRawGroups(ctx, p.admin, p.a.config.RuntimeRole); err == nil {
		t.Fatal("exposed raw groups accepted by initializer")
	}
	if _, err = s.advanceHistoricalConversationRawGroups(ctx, claimed, p.a.config.RuntimeRole, ring); err == nil {
		t.Fatal("exposed raw groups accepted by worker")
	}
	api, err = tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(api)
	if err = requireHistoricalErasureInvalidation(ctx, api); err == nil {
		t.Fatal("exposed raw groups accepted by erasure")
	}
}
