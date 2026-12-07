package app

import (
	"context"
	"encoding/json"
	"testing"
)

func historicalCompletedAuditDownload(t *testing.T, sensitive bool) (*projectionFixture, *historicalJobStore, historicalJob, *historicalKeyRing, *Session) {
	t.Helper()
	p, store, query := historicalAuditFixture(t)
	query.Identity = sensitive
	historicalAuditWorkerSeed(t, p, query, 1)
	historicalAuditPrepare(t, p, query)
	job, err := store.claim(context.Background(), p.org, historicalTestID(491))
	if err != nil {
		t.Fatal(err)
	}
	ring := historicalAuditWorkerRing(t)
	done := false
	for range 4 {
		work, err := store.advanceHistoricalAudit(context.Background(), job, p.a.config.RuntimeRole, ring)
		if err != nil {
			t.Fatal(err)
		}
		if work.Complete {
			done = true
			break
		}
	}
	if !done {
		t.Fatal("fixture did not complete its source job")
	}
	session := &Session{OrganizationID: p.org, UserID: p.user, TokenHash: hash(p.sessions["owner"].Value)}
	return p, store, job, ring, session
}

func TestHistoricalInteractiveArtifactsUseCurrentSessionAndKeepRuntimeTablesPrivate(t *testing.T) {
	p, _, job, ring, session := historicalCompletedAuditDownload(t, false)
	ctx := context.Background()
	tx := historicalRuntimeTx(t, p.observabilityFixture, true)
	defer rollbackReadmodelWork(tx)
	var raw bool
	if err := tx.QueryRow(ctx, `SELECT has_table_privilege(current_user,'public.historical_jobs','SELECT,INSERT,UPDATE,DELETE')
 OR has_table_privilege(current_user,'public.historical_pages','SELECT,INSERT,UPDATE,DELETE')
 OR has_table_privilege(current_user,'public.historical_budget','SELECT,INSERT,UPDATE,DELETE')`).Scan(&raw); err != nil || raw {
		t.Fatal("interactive adapter required raw private table privileges", raw, err)
	}
	actual, request, query, plain, err := historicalInteractiveArtifacts(ctx, tx, p.a.config.RuntimeRole, session, job.Scope.Job, 0, ring)
	defer clear(plain)
	if err != nil || actual.Scope != job.Scope || query.Family != "audit" || !historicalSnapshotValid(request.Snapshot) {
		t.Fatal("current-authorized artifact could not be opened through runtime entries", err)
	}
	var locators []historicalAuditLocator
	if err = json.Unmarshal(plain, &locators); err != nil || len(locators) != 1 {
		t.Fatal("current-authorized ciphertext changed its exact source locators", err)
	}
	for _, candidate := range []struct {
		session Session
		page    uint32
	}{
		{Session{OrganizationID: p.org, UserID: p.user, TokenHash: session.TokenHash, APIKeyID: historicalTestID(492)}, 0},
		{Session{OrganizationID: p.org, UserID: p.user, TokenHash: session.TokenHash, tokenAuth: true}, 0},
		{Session{OrganizationID: p.org, UserID: historicalTestID(493), TokenHash: session.TokenHash}, 0},
		{*session, 1}, {*session, 65536},
	} {
		_, _, _, denied, err := historicalInteractiveArtifacts(ctx, tx, p.a.config.RuntimeRole, &candidate.session, job.Scope.Job, candidate.page, ring)
		if err == nil || denied != nil {
			clear(denied)
			t.Fatal("unbound actor, machine credential or absent page returned plaintext")
		}
	}
}

func TestHistoricalInteractiveArtifactsRecheckFreshMFAAndPolicyBeforeOpening(t *testing.T) {
	p, _, job, ring, session := historicalCompletedAuditDownload(t, true)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.sessions SET mfa_verified_at=clock_timestamp()-interval '6 minutes' WHERE token_hash=$1`, session.TokenHash); err != nil {
		t.Fatal(err)
	}
	read := func(allowed bool) {
		t.Helper()
		tx := historicalRuntimeTx(t, p.observabilityFixture, true)
		defer rollbackReadmodelWork(tx)
		_, _, _, plain, err := historicalInteractiveArtifacts(ctx, tx, p.a.config.RuntimeRole, session, job.Scope.Job, 0, ring)
		defer clear(plain)
		if allowed {
			if err != nil || len(plain) == 0 {
				t.Fatal("fresh current session could not open its unchanged result", err)
			}
		} else if err == nil || plain != nil {
			t.Fatal("stale interactive authority returned plaintext")
		}
	}
	read(false)
	if _, err := p.admin.Exec(ctx, `UPDATE public.sessions SET mfa_verified_at=clock_timestamp() WHERE token_hash=$1`, session.TokenHash); err != nil {
		t.Fatal(err)
	}
	read(true)
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET require_mfa=NOT require_mfa WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	read(false)
}

func TestHistoricalInteractiveArtifactsRequirePrivacyGuardAndExactCheckedEntry(t *testing.T) {
	p, _, job, ring, session := historicalCompletedAuditDownload(t, false)
	ctx := context.Background()
	unguarded := historicalRuntimeTx(t, p.observabilityFixture, false)
	_, _, _, plain, err := historicalInteractiveArtifacts(ctx, unguarded, p.a.config.RuntimeRole, session, job.Scope.Job, 0, ring)
	clear(plain)
	rollbackReadmodelWork(unguarded)
	if err == nil || plain != nil {
		t.Fatal("unguarded download opened ciphertext")
	}
	if _, err = p.admin.Exec(ctx, `ALTER FUNCTION public.historical_job_status(uuid,uuid,bytea) SET search_path=public,pg_temp`); err != nil {
		t.Fatal(err)
	}
	guarded := historicalRuntimeTx(t, p.observabilityFixture, true)
	_, _, _, plain, err = historicalInteractiveArtifacts(ctx, guarded, p.a.config.RuntimeRole, session, job.Scope.Job, 0, ring)
	clear(plain)
	rollbackReadmodelWork(guarded)
	if err == nil || plain != nil {
		t.Fatal("altered definer entry drove an interactive download")
	}
	if _, err = p.admin.Exec(ctx, `ALTER FUNCTION public.historical_job_status(uuid,uuid,bytea) SET search_path=pg_catalog,pg_temp`); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.historical_pages SET result_cipher=set_byte(result_cipher,0,get_byte(result_cipher,0)#1) WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job); err != nil {
		t.Fatal(err)
	}
	guarded = historicalRuntimeTx(t, p.observabilityFixture, true)
	_, _, _, plain, err = historicalInteractiveArtifacts(ctx, guarded, p.a.config.RuntimeRole, session, job.Scope.Job, 0, ring)
	clear(plain)
	rollbackReadmodelWork(guarded)
	if err == nil || plain != nil {
		t.Fatal("tampered result returned interactive plaintext")
	}
}
