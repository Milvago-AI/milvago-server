package app

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
)

func newHistoricalErasureFixture(t *testing.T) (*projectionFixture, *historicalJobStore) {
	t.Helper()
	p, _ := newIdentityBindingProtocolFixture(t)
	initializeFixtureIdentityErasureAPI(t, p)
	limits := historicalJobLimits{Jobs: 4, OrganizationJobs: 3, ActorJobs: 2, Bytes: 8 << 20, OrganizationBytes: 6 << 20, ActorBytes: 4 << 20}
	store, err := initializeHistoricalJobs(context.Background(), p.admin, limits)
	if err != nil {
		t.Fatal(err)
	}
	if err = initializeHistoricalJobAPI(context.Background(), p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	return p, store
}

func seedHistoricalErasureResult(t *testing.T, p *projectionFixture, s *historicalJobStore, pages int) historicalArtifactContext {
	t.Helper()
	ctx := context.Background()
	scope, created, request := historicalTestRequest(t, p.observabilityFixture, 200)
	if err := s.create(ctx, scope, created, request, 1<<20, historicalTestQuery(created)); err != nil {
		t.Fatal(err)
	}
	lease := historicalTestID(201)
	if _, err := s.claim(ctx, p.org, lease); err != nil {
		t.Fatal(err)
	}
	scope.Purpose = "result"
	for i := range pages {
		scope.Index = uint32(i)
		var cursor []byte
		if i < pages-1 {
			cursor = bytes.Repeat([]byte{56}, 40)
		}
		if err := s.appendPage(ctx, scope, lease, bytes.Repeat([]byte{55}, 40), cursor, i == pages-1); err != nil {
			t.Fatal(err)
		}
	}
	return scope
}

func TestHistoricalJobsErasureHTTPInvalidatesResultsAndWaitsForBoundedCleanup(t *testing.T) {
	p, s := newHistoricalErasureFixture(t)
	ctx := context.Background()
	scope := seedHistoricalErasureResult(t, p, s, 33)
	if _, err := s.readPage(ctx, scope); err != nil {
		t.Fatal("completed fixture unavailable before erasure", err)
	}
	requireHTTP(t, p.as("owner", "DELETE", "/api/subjects/"+p.subject, nil), 202)
	if got, err := s.readPage(ctx, scope); err == nil || got != nil {
		t.Fatal("accepted erasure still disclosed an old result", err)
	}
	if _, err := s.claim(ctx, p.org, historicalTestID(202)); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("erasure left historical work claimable", err)
	}
	drained := false
	for range 32 {
		pass, err := processConversationErasureJobBatch(ctx, p.admin, p.org, p.subject, 5000)
		if err != nil || pass.Waiting {
			t.Fatal(pass, err)
		}
		if pass.SourceExhausted && pass.Facts == 0 {
			drained = true
			break
		}
	}
	if !drained {
		t.Fatal("source erasure did not drain")
	}
	job, claimed, err := claimConversationErasureJob(ctx, p.admin, p.org, p.subject)
	if err != nil || !claimed {
		t.Fatal(claimed, err)
	}
	pass, next, err := eraseIdentityDisclosureArtifactsBatch(ctx, p.admin, job, 5000)
	if err != nil || !pass.Waiting || pass.PIICleared || next != job {
		t.Fatal("erasure passed stored historical disclosures", pass, err)
	}
	if done, err := s.cleanup(ctx, p.org, scope.Job, p.user, false); err != nil || done {
		t.Fatal("historical erasure exceeded32 pages", done, err)
	}
	pass, next, err = eraseIdentityDisclosureArtifactsBatch(ctx, p.admin, job, 5000)
	if err != nil || !pass.Waiting || pass.PIICleared || next != job {
		t.Fatal("partial historical cleanup advanced erasure", pass, err)
	}
	if done, err := s.cleanup(ctx, p.org, scope.Job, p.user, false); err != nil || !done {
		t.Fatal("historical cleanup did not finish", done, err)
	}
	pass, next, err = eraseIdentityDisclosureArtifactsBatch(ctx, p.admin, job, 5000)
	if err != nil || pass.Waiting || !pass.PIICleared || next.Revision != job.Revision+1 {
		t.Fatal("drained historical artifacts did not release local erasure", pass, err)
	}
	if err = releaseConversationErasureJob(ctx, p.admin, next); err != nil {
		t.Fatal(err)
	}
	var pending bool
	if err = p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2)`, p.org, p.subject).Scan(&pending); err != nil || !pending {
		t.Fatal("local cleanup falsely completed external erasure", pending, err)
	}
}

func TestHistoricalJobsErasureCancellationRollsBackWithPendingDecision(t *testing.T) {
	p, s := newHistoricalErasureFixture(t)
	ctx := context.Background()
	scope := seedHistoricalErasureResult(t, p, s, 1)
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(`+barrierKeySQL+`)`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = requireIdentityErasureAPI(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT public.request_identity_erasure($1,$2)`, p.org, p.subject); err != nil {
		t.Fatal(err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := s.readPage(ctx, scope); err != nil || len(got) != 40 {
		t.Fatal("rolled-back erasure retained cancellation", err)
	}
	var pending bool
	if err = p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2)`, p.org, p.subject).Scan(&pending); err != nil || pending {
		t.Fatal("rolled-back decision retained pending work", pending, err)
	}
}

func TestHistoricalJobsErasureRefusesWeakenedInvalidatorBeforeAccepting(t *testing.T) {
	p, s := newHistoricalErasureFixture(t)
	ctx := context.Background()
	scope := seedHistoricalErasureResult(t, p, s, 1)
	if _, err := p.admin.Exec(ctx, `ALTER FUNCTION public.invalidate_historical_jobs_for_erasure(uuid) SECURITY INVOKER`); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, p.as("owner", "DELETE", "/api/subjects/"+p.subject, nil), 503)
	if _, err := p.admin.Exec(ctx, `ALTER FUNCTION public.invalidate_historical_jobs_for_erasure(uuid) SECURITY DEFINER`); err != nil {
		t.Fatal(err)
	}
	if got, err := s.readPage(ctx, scope); err != nil || len(got) != 40 {
		t.Fatal("refused erasure mutated old result", err)
	}
	var pending bool
	if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2)`, p.org, p.subject).Scan(&pending); err != nil || pending {
		t.Fatal("weakened invalidator accepted pending erasure", pending, err)
	}
	tx := historicalRuntimeTx(t, p.observabilityFixture, true)
	_, err := tx.Exec(ctx, `SELECT public.invalidate_historical_jobs_for_erasure($1)`, p.org)
	requireHistoricalSQLState(t, err, "42501")
}
