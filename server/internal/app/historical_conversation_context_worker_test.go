package app

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/jackc/pgx/v5"
	"testing"
	"time"
)

func contextStageJob(t *testing.T, store *historicalJobStore, claimed historicalJob, role string) historicalJob {
	t.Helper()
	tx, err := store.beginAuthorizedFrame(context.Background(), claimed, role)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	job, _, err := historicalFrameJob(context.Background(), tx, claimed)
	if err != nil {
		t.Fatal(err)
	}
	return job
}

func TestHistoricalConversationContextStagePersistsScopesResumesAndCleansBothStores(t *testing.T) {
	p, store, q, claimed, _ := historicalContextFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	for range 2 {
		if err := initializeHistoricalConversationContextFacts(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
			t.Fatal(err)
		}
	}
	done, replaced := false, false
	for range 64 {
		work, err := store.advanceHistoricalConversationContext(ctx, claimed, p.a.config.RuntimeRole, ring)
		if err != nil {
			t.Fatal(err)
		}
		if work.Scanned > 128 || work.Stored > 128 {
			t.Fatal("context worker exceeded its source frame")
		}
		if work.Stored > 0 && !replaced {
			if _, err = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); err != nil {
				t.Fatal(err)
			}
			next, err := store.claim(ctx, p.org, historicalTestID(4900))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = store.advanceHistoricalConversationContext(ctx, claimed, p.a.config.RuntimeRole, ring); err == nil {
				t.Fatal("old lease advanced context")
			}
			claimed = next
			replaced = true
		}
		if work.ScanComplete {
			done = true
			break
		}
	}
	if !done || !replaced {
		t.Fatal("context did not finish through its replacement lease")
	}
	job := contextStageJob(t, store, claimed, p.a.config.RuntimeRole)
	if job.Pages != 0 || job.State != "running" {
		t.Fatal("context completion was exposed as a conversation result")
	}
	root := bytes.Repeat([]byte{71}, 32)
	contextRoot, err := historicalConversationContextRoot(time.Now(), root, job.Scope)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(contextRoot)
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	plain, err := openHistoricalArtifact(time.Now(), root, scope, job.Cursor)
	if err != nil {
		t.Fatal(err)
	}
	progress, err := decodeHistoricalConversationContextProgress(plain, job, q)
	clear(plain)
	if err != nil || !progress.Done || !progress.Selected.Done {
		t.Fatal("context completion proof is not durable", err)
	}
	tx, err := store.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	rows, err := tx.Query(ctx, `SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_context_facts WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	found := map[string]bool{}
	var contextCharge int64
	for rows.Next() {
		var a, b, wire []byte
		var n uint32
		if err = rows.Scan(&a, &b, &n, &wire); err != nil {
			t.Fatal(err)
		}
		if len(a) != 32 || len(b) != 32 || n > job.Checkpoint {
			t.Fatal("unproven context row")
		}
		tokens := historicalConversationFactTokens{Scope: [32]byte(a), Event: [32]byte(b)}
		f, e := openHistoricalConversationFact(time.Now(), contextRoot, job.Scope, historicalConversationContextWindow(job), tokens, n, wire)
		if e != nil || found[f.ID] {
			t.Fatal("context duplicated or cannot be authenticated", e)
		}
		if _, e = openHistoricalConversationFact(time.Now(), root, job.Scope, historicalConversationContextWindow(job), tokens, n, wire); e == nil {
			t.Fatal("context opened with selected-fact key")
		}
		found[f.ID] = true
		contextCharge += int64(len(wire) + historicalConversationFactCharge)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	rollbackReadmodelWork(tx)
	if len(found) != 472 || found[historicalTestID(4803)] || !found[historicalTestID(4800)] || !found[historicalTestID(4801)] {
		t.Fatal("context lost out-of-window facts or accepted late data", len(found))
	}
	var selectedCount int
	var selectedCharge int64
	if err = p.admin.QueryRow(ctx, `SELECT count(*),coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job).Scan(&selectedCount, &selectedCharge); err != nil {
		t.Fatal(err)
	}
	if selectedCount != 470 || job.Used != int64(len(job.Request)+len(job.Cursor))+selectedCharge+contextCharge {
		t.Fatal("context/selection quota mismatch", selectedCount, job.Used)
	}
	if _, err = store.advanceHistoricalConversationScan(ctx, claimed, p.a.config.RuntimeRole, ring); err == nil {
		t.Fatal("context cursor restarted the selected source")
	}
	if work, e := store.advanceHistoricalConversationContext(ctx, claimed, p.a.config.RuntimeRole, ring); e != nil || !work.ScanComplete || work.Stored != 0 {
		t.Fatal("completed context replayed data", work, e)
	}
	api, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	err = api.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_context_facts`).Scan(&count)
	rollbackReadmodelWork(api)
	if err == nil {
		t.Fatal("API read private context")
	}
	previous := 942
	collected := false
	for range 64 {
		ended, e := store.cleanup(ctx, p.org, job.Scope.Job, job.Scope.Actor, true)
		if e != nil {
			t.Fatal(e)
		}
		if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT count(*) FROM public.historical_conversation_context_facts WHERE organization_id=$1 AND job_id=$2)`, p.org, job.Scope.Job).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if previous-count > 32 || ended && count != 0 {
			t.Fatal("cleanup violated shared bound or released live data", previous, count)
		}
		previous = count
		if ended {
			collected = true
			break
		}
	}
	if !collected {
		t.Fatal("context GC did not release the completed physical cleanup")
	}
	if jobs, _ := historicalBudget(t, store, p.org); jobs != 0 {
		t.Fatal("context GC leaked reservation")
	}
}

func TestHistoricalConversationContextStageRollsBackAtCheckpointQuota(t *testing.T) {
	p, store, q, claimed, witness := historicalContextFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	root := bytes.Repeat([]byte{71}, 32)
	if err := initializeHistoricalConversationContextFacts(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	job := contextStageJob(t, store, claimed, p.a.config.RuntimeRole)
	selected, err := historicalConversationSelectedCompletion(time.Now(), root, job, q)
	if err != nil {
		t.Fatal(err)
	}
	progress := historicalConversationContextProgress{Phase: "conversation-context-v1", Selected: selected, Witness: &witness, Source: historicalEventCursor{Day: historicalUTCDay(q.From)}}
	plain, err := json.Marshal(progress)
	if err != nil {
		t.Fatal(err)
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	initial, err := sealHistoricalArtifact(time.Now(), root, scope, plain)
	clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	used := job.Used + int64(len(initial)-len(job.Cursor))
	if _, err = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET cursor_cipher=$3,used_bytes=$4 WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job, initial, used); err != nil {
		t.Fatal(err)
	}
	job = contextStageJob(t, store, claimed, p.a.config.RuntimeRole)
	frame, err := historicalContextCall(t, p, store, claimed, witness, progress.Source)
	if err != nil || len(frame.Facts) != 128 {
		t.Fatal("quota fixture lacks a full context frame", err, len(frame.Facts))
	}
	contextRoot, err := historicalConversationContextRoot(time.Now(), root, job.Scope)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(contextRoot)
	var added int64
	for _, f := range frame.Facts {
		_, wire, e := sealHistoricalConversationFact(time.Now(), contextRoot, job.Scope, historicalConversationContextWindow(job), job.Checkpoint+1, f)
		if e != nil {
			t.Fatal(e)
		}
		added += int64(len(wire) + historicalConversationFactCharge)
	}
	next := progress
	next.Source = frame.Next
	encoded, _ := json.Marshal(next)
	if len(encoded)+28 <= len(initial) {
		t.Fatal("quota fixture cursor does not grow")
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job, used+added); err != nil {
		t.Fatal(err)
	}
	if _, err = store.advanceHistoricalConversationContext(ctx, claimed, p.a.config.RuntimeRole, ring); err != errHistoricalJobQuota {
		t.Fatal("context checkpoint quota was not enforced", err)
	}
	current := contextStageJob(t, store, claimed, p.a.config.RuntimeRole)
	var count int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_context_facts WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 || current.Checkpoint != job.Checkpoint || current.Used != used || !bytes.Equal(current.Cursor, initial) {
		t.Fatal("failed context checkpoint left partial data or progress")
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job, claimed.Reserved); err != nil {
		t.Fatal(err)
	}
	if work, e := store.advanceHistoricalConversationContext(ctx, claimed, p.a.config.RuntimeRole, ring); e != nil || work.Stored != 128 {
		t.Fatal("context retry failed", work, e)
	}
}

func TestHistoricalConversationContextStoreRejectsWeakenedAuthority(t *testing.T) {
	p, store, _, _, _ := historicalContextFixture(t)
	ctx := context.Background()
	if err := initializeHistoricalConversationContextFacts(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	baseline, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	err = requireHistoricalErasureInvalidation(ctx, baseline)
	rollbackReadmodelWork(baseline)
	if err != nil {
		t.Fatal("intact context erasure authority rejected", err)
	}
	role := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	if _, err := p.admin.Exec(ctx, `GRANT SELECT ON public.historical_conversation_context_facts TO `+role); err != nil {
		t.Fatal(err)
	}
	if err := initializeHistoricalConversationContextFacts(ctx, p.admin, p.a.config.RuntimeRole); err == nil {
		t.Fatal("initializer accepted exposed context")
	}
	if tx, err := store.begin(ctx, p.org); err == nil {
		rollbackReadmodelWork(tx)
		t.Fatal("worker accepted exposed context")
	}
	api, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(api)
	if err = requireHistoricalErasureInvalidation(ctx, api); err == nil {
		t.Fatal("erasure accepted exposed context")
	}
}
