package app

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestHistoricalInventoryWebErasureCancelsLeaseAndWaitsForBoundedParts(t *testing.T) {
	p, store := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	role := p.a.config.RuntimeRole
	if err := initializeHistoricalInventoryWebParts(ctx, p.admin, role); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	q := historicalQuery{Version: 1, Family: "inventory", From: now.Add(-2 * time.Hour), Until: now.Add(-time.Hour)}
	scope, _ := historicalAuditPrepare(t, p, q)
	job, err := store.claim(ctx, p.org, historicalTestID(1890))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := store.beginAuthorizedFrame(ctx, job, role)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	job, now, err = historicalFrameJob(ctx, tx, job)
	if err != nil {
		t.Fatal(err)
	}
	root := bytes.Repeat([]byte{71}, 32)
	deltas := make([]historicalInventoryWebDelta, 33)
	for i := range deltas {
		deltas[i] = historicalInventoryWebDelta{Provider: "synthetic.invalid", Device: historicalTestID(1920 + i),
			Visits: 1, FirstAt: q.From, LastAt: q.From}
	}
	if err = mergeHistoricalInventoryWebBatchTx(ctx, tx, job, now, root, q, deltas); err != nil {
		t.Fatal(err)
	}
	end := historicalUTCDay(q.Until)
	if end.Before(q.Until) {
		end = end.Add(24 * time.Hour)
	}
	wire, err := json.Marshal(historicalEventCursor{Day: end, Done: true})
	if err != nil {
		t.Fatal(err)
	}
	cursorScope := scope
	cursorScope.Purpose, cursorScope.Index = "cursor", 1
	cipher, err := sealHistoricalArtifact(now, root, cursorScope, wire)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.publishBatchTx(ctx, tx, scope, job.Lease, historicalBatch{Cursor: cipher}); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	// The restriction replay uses this same in-transaction invalidation. Its
	// cursor/floor rollback must also roll back the historical cancellation.
	replay, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(replay)
	if _, err = replay.Exec(ctx, `SELECT pg_advisory_xact_lock(`+barrierKeySQL+`)`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = invalidateHistoricalJobsForRestriction(ctx, replay, p.org); err != nil {
		t.Fatal(err)
	}
	if err = replay.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	path := "/api/subjects/" + p.subject
	safeRole := pgx.Identifier{role}.Sanitize()
	if _, err = p.admin.Exec(ctx, `GRANT SELECT ON public.historical_inventory_web_parts TO `+safeRole); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, p.as("owner", "DELETE", path, nil), 503)
	if _, err = p.admin.Exec(ctx, `REVOKE SELECT ON public.historical_inventory_web_parts FROM `+safeRole); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, _, state := historicalProgressState(t, store, job)
	if state != "running" {
		t.Fatal("refused erasure changed the job state", state)
	}
	requireHTTP(t, p.as("owner", "DELETE", path, nil), 202)
	_, _, _, _, _, state = historicalProgressState(t, store, job)
	if state != "cancelled" {
		t.Fatal("accepted erasure left staged counters in a live job", state)
	}
	if stale, err := store.beginAuthorizedFrame(ctx, job, role); err == nil {
		rollbackReadmodelWork(stale)
		t.Fatal("erasure left the old lease usable")
	}

	sourceDrained := false
	for range 32 {
		pass, err := processConversationErasureJobBatch(ctx, p.admin, p.org, p.subject, 5000)
		if err != nil || pass.Waiting {
			t.Fatal(pass, err)
		}
		if pass.SourceExhausted && pass.Facts == 0 {
			sourceDrained = true
			break
		}
	}
	if !sourceDrained {
		t.Fatal("fixture did not finish the source phase")
	}
	erasure, claimed, err := claimConversationErasureJob(ctx, p.admin, p.org, p.subject)
	if err != nil || !claimed {
		t.Fatal(claimed, err)
	}
	for i := range 2 {
		pass, next, err := eraseIdentityDisclosureArtifactsBatch(ctx, p.admin, erasure, 5000)
		if err != nil || !pass.Waiting || pass.PIICleared || next != erasure {
			t.Fatal("erasure advanced while encrypted counters remained", i, pass, err)
		}
		done, err := store.cleanup(ctx, p.org, scope.Job, scope.Actor, false)
		if err != nil || done != (i == 1) {
			t.Fatal("keyless cleanup exceeded its bound or failed to drain", i, done, err)
		}
	}
	pass, next, err := eraseIdentityDisclosureArtifactsBatch(ctx, p.admin, erasure, 5000)
	if err != nil || pass.Waiting || !pass.PIICleared || next.Revision != erasure.Revision+1 {
		t.Fatal("empty staging did not release local erasure", pass, err)
	}
	if err = releaseConversationErasureJob(ctx, p.admin, next); err != nil {
		t.Fatal(err)
	}
	var externalPending bool
	if err = p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2)`, p.org, p.subject).Scan(&externalPending); err != nil || !externalPending {
		t.Fatal("local staged cleanup incorrectly finished the external proof", externalPending, err)
	}
}
