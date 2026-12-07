package app

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func newHistoricalAuthorityFixture(t *testing.T) (*projectionFixture, *historicalJobStore) {
	t.Helper()
	p, s := newHistoricalErasureFixture(t)
	for range 2 {
		if err := initializeHistoricalAuthority(context.Background(), p.admin); err != nil {
			t.Fatal("historical policy installation did not initialize or resume", err)
		}
	}
	return p, s
}

func historicalCurrentStamp(t *testing.T, p *projectionFixture, query historicalQuery) string {
	t.Helper()
	tx := historicalRuntimeTx(t, p.observabilityFixture, true)
	hash, err := historicalAuthorityFingerprint(context.Background(), tx, p.a.config.RuntimeRole, query.summary(), hash(p.sessions["owner"].Value))
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	return hash
}

func historicalEpochGeneration(t *testing.T, p *projectionFixture) int64 {
	t.Helper()
	var generation int64
	if err := p.admin.QueryRow(context.Background(), `SELECT generation FROM public.historical_policy_epochs WHERE organization_id=$1`, p.org).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	return generation
}

func historicalPrivacyChangeBody(t *testing.T, p *projectionFixture) map[string]any {
	t.Helper()
	response := p.as("owner", "GET", "/api/privacy", nil)
	requireHTTP(t, response, 200)
	var view PrivacyView
	if err := json.Unmarshal(response.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	view.Config.ShareFleet = !view.Config.ShareFleet
	return map[string]any{"revision": view.Revision, "config": view.Config, "reason": "Synthetic historical authority policy qualification"}
}

func TestHistoricalAuthorityStableAcrossTimeAndPolicyChangeInvalidatesCiphertext(t *testing.T) {
	p, s := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	scope, created, _ := historicalTestRequest(t, p.observabilityFixture, 210)
	query := historicalTestQuery(created)
	scope.Authority = historicalCurrentStamp(t, p, query)
	if again := historicalCurrentStamp(t, p, query); again != scope.Authority {
		t.Fatal("authority stamp changed merely because time advanced")
	}
	payload, _ := json.Marshal(query)
	request, err := sealHistoricalArtifact(created, bytes.Repeat([]byte{71}, 32), scope, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.create(ctx, scope, created, request, 1<<20, query); err != nil {
		t.Fatal(err)
	}
	lease := historicalTestID(211)
	if _, err = s.claim(ctx, p.org, lease); err != nil {
		t.Fatal(err)
	}
	scope.Purpose = "result"
	ciphertext, err := sealHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), scope, []byte(`{"rows":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err = s.appendPage(ctx, scope, lease, ciphertext, nil, true); err != nil {
		t.Fatal(err)
	}
	before := historicalEpochGeneration(t, p)
	requireHTTP(t, p.as("owner", "PUT", "/api/privacy", historicalPrivacyChangeBody(t, p)), 200)
	if after := historicalEpochGeneration(t, p); after <= before {
		t.Fatal("actual privacy mutation did not advance authority", before, after)
	}
	current := scope
	current.Authority = historicalCurrentStamp(t, p, query)
	if current.Authority == scope.Authority {
		t.Fatal("policy mutation retained old authority")
	}
	if plain, err := openHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), current, ciphertext); err == nil || plain != nil {
		t.Fatal("old ciphertext decrypted under current policy", err)
	}
	tx := historicalRuntimeTx(t, p.observabilityFixture, true)
	var result []byte
	if err = tx.QueryRow(ctx, `SELECT public.historical_job_page($1,$2,$3,0,$4)`, p.org, scope.Job, hash(p.sessions["owner"].Value), current.Authority).Scan(&result); err != nil || result != nil {
		t.Fatal("SQL disclosed an old result under a current policy stamp", err)
	}
}

func TestHistoricalAuthorityPolicyTransactionsCoalesceAndRollbackWithoutReuse(t *testing.T) {
	p, _ := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	before := historicalEpochGeneration(t, p)
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(`+barrierKeySQL+`)`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE public.settings SET require_mfa=NOT require_mfa WHERE organization_id=$1;
 UPDATE public.privacy_settings SET revision=revision+1 WHERE organization_id=$1`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
		t.Fatal(err)
	}
	var during int64
	if err = tx.QueryRow(ctx, `SELECT generation FROM public.historical_policy_epochs WHERE organization_id=$1`, p.org).Scan(&during); err != nil || during != before+1 {
		t.Fatal("one transaction advanced authority more than once", before, during, err)
	}
	_, err = historicalAuthorityFingerprint(ctx, tx, p.a.config.RuntimeRole, historicalTestQuery(time.Now().UTC().Truncate(time.Microsecond)).summary(), hash(p.sessions["owner"].Value))
	requireHistoricalSQLState(t, err, "55000")
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if after := historicalEpochGeneration(t, p); after != before {
		t.Fatal("rolled-back policy consumed an authority version", before, after)
	}
}

func TestHistoricalAuthorityDisabledPolicyHookRefusesHTTPMutationAndRestart(t *testing.T) {
	p, _ := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	body := historicalPrivacyChangeBody(t, p)
	before := historicalEpochGeneration(t, p)
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.privacy_settings DISABLE TRIGGER historical_policy_epoch`); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, p.as("owner", "PUT", "/api/privacy", body), 503)
	if err := initializeHistoricalAuthority(ctx, p.admin); err == nil {
		t.Fatal("restart silently repaired a missing policy hook")
	}
	if after := historicalEpochGeneration(t, p); after != before {
		t.Fatal("refused policy mutation changed authority", before, after)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.privacy_settings ENABLE TRIGGER historical_policy_epoch`); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, p.as("owner", "PUT", "/api/privacy", body), 200)
	if after := historicalEpochGeneration(t, p); after <= before {
		t.Fatal("restored hook did not advance current authority")
	}
	for _, statement := range []string{`SELECT * FROM public.historical_policy_epochs`, `UPDATE public.historical_policy_epochs SET generation=1`, `SELECT public.bump_historical_policy_epoch()`} {
		if _, err := p.a.db.Exec(ctx, statement); err == nil {
			t.Fatal("runtime gained private authority storage access", statement)
		}
	}
}

func TestHistoricalAuthorityHeartbeatUpdatesDoNotInvalidateJobsButRevocationDoes(t *testing.T) {
	p, _ := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	before := historicalEpochGeneration(t, p)
	if _, err := p.admin.Exec(ctx, `UPDATE public.devices SET last_seen=clock_timestamp() WHERE organization_id=$1 AND id=$2;
 UPDATE public.devices SET status=status WHERE organization_id=$1 AND id=$2`, pgx.QueryExecModeSimpleProtocol, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if after := historicalEpochGeneration(t, p); after != before {
		t.Fatal("heartbeat/no-op invalidated historical authority", before, after)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.devices SET status='revoked' WHERE organization_id=$1 AND id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if after := historicalEpochGeneration(t, p); after <= before {
		t.Fatal("device revocation did not invalidate authority")
	}
}

func TestHistoricalAuthorityPinnedFramePreventsPolicyCommitUntilReleased(t *testing.T) {
	p, _ := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	query := historicalTestQuery(time.Now().UTC().Truncate(time.Microsecond))
	frame := historicalRuntimeTx(t, p.observabilityFixture, true)
	original, err := historicalAuthorityFingerprint(ctx, frame, p.a.config.RuntimeRole, query.summary(), hash(p.sessions["owner"].Value))
	if err != nil {
		t.Fatal(err)
	}
	writer, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(writer)
	if err = boundStorageTransaction(ctx, writer); err != nil {
		t.Fatal(err)
	}
	_, err = writer.Exec(ctx, `UPDATE public.settings SET require_mfa=NOT require_mfa WHERE organization_id=$1`, p.org)
	requireHistoricalSQLState(t, err, "55P03")
	if err = writer.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err = frame.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.settings SET require_mfa=NOT require_mfa WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if current := historicalCurrentStamp(t, p, query); current == original {
		t.Fatal("released policy mutation retained the earlier frame")
	}
}

func historicalAcceptedWorkerJob(t *testing.T, p *projectionFixture, s *historicalJobStore, id int, sensitive bool) historicalJob {
	t.Helper()
	ctx := context.Background()
	scope, created, _ := historicalTestRequest(t, p.observabilityFixture, id)
	query := historicalTestQuery(created)
	query.Content = sensitive
	if sensitive {
		if _, err := p.admin.Exec(ctx, `UPDATE public.sessions SET mfa_verified_at=clock_timestamp() WHERE token_hash=$1`, hash(p.sessions["owner"].Value)); err != nil {
			t.Fatal(err)
		}
	}
	tx := historicalRuntimeTx(t, p.observabilityFixture, true)
	var err error
	scope.Authority, err = historicalAuthorityFingerprint(ctx, tx, p.a.config.RuntimeRole, query.summary(), hash(p.sessions["owner"].Value))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	request, err := sealHistoricalArtifact(created, bytes.Repeat([]byte{71}, 32), scope, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err = historicalPrepareThroughAPI(ctx, tx, scope, created, request, 1<<20, query, hash(p.sessions["owner"].Value)); err != nil {
		t.Fatal("real session admission did not accept worker request", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	job, err := s.claim(ctx, p.org, historicalTestID(id+1))
	if err != nil || job.Scope.Job != scope.Job || job.Scope.Authority != scope.Authority {
		t.Fatal("worker did not claim its accepted request", err)
	}
	return job
}

func TestHistoricalAuthorityWorkerSurvivesSessionExpiryButDownloadRequiresFreshMFA(t *testing.T) {
	p, s := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	job := historicalAcceptedWorkerJob(t, p, s, 220, true)
	digest := hash(p.sessions["owner"].Value)
	if _, err := p.admin.Exec(ctx, `UPDATE public.sessions SET expires_at=clock_timestamp()-interval '1 minute',mfa_verified_at=clock_timestamp()-interval '6 minutes' WHERE token_hash=$1`, digest); err != nil {
		t.Fatal(err)
	}
	denied := historicalRuntimeTx(t, p.observabilityFixture, true)
	_, err := historicalAuthorityFingerprint(ctx, denied, p.a.config.RuntimeRole, job.Query, digest)
	requireHistoricalSQLState(t, err, "42501")
	rollbackReadmodelWork(denied)
	frame, err := s.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal("background work wrongly depended on the creation browser session", err)
	}
	plain, err := openHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, job.Request)
	if err != nil || !bytes.Contains(plain, []byte(`"include_content":true`)) {
		t.Fatal("authorized worker did not decrypt its exact accepted request", err)
	}
	clear(plain)
	if err = frame.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.sessions SET expires_at=clock_timestamp()+interval '1 hour' WHERE token_hash=$1`, digest); err != nil {
		t.Fatal(err)
	}
	denied = historicalRuntimeTx(t, p.observabilityFixture, true)
	_, err = historicalAuthorityFingerprint(ctx, denied, p.a.config.RuntimeRole, job.Query, digest)
	requireHistoricalSQLState(t, err, "42501")
	rollbackReadmodelWork(denied)
	if _, err = p.admin.Exec(ctx, `UPDATE public.sessions SET mfa_verified_at=clock_timestamp() WHERE token_hash=$1`, digest); err != nil {
		t.Fatal(err)
	}
	fresh := historicalRuntimeTx(t, p.observabilityFixture, true)
	stamp, err := historicalAuthorityFingerprint(ctx, fresh, p.a.config.RuntimeRole, job.Query, digest)
	if err != nil || stamp != job.Scope.Authority {
		t.Fatal("fresh interactive authorization could not reopen the same policy context", err)
	}
}

func TestHistoricalAuthorityWorkerRefusesRevokedRightsAndChangedPolicy(t *testing.T) {
	for _, mutation := range []string{
		`DELETE FROM public.memberships WHERE organization_id=$1 AND user_id=$2`,
		`UPDATE public.settings SET require_mfa=NOT require_mfa WHERE organization_id=$1 AND $2::uuid IS NOT NULL`,
	} {
		t.Run(mutation[:6], func(t *testing.T) {
			p, s := newHistoricalAuthorityFixture(t)
			ctx := context.Background()
			job := historicalAcceptedWorkerJob(t, p, s, 230, false)
			if _, err := p.admin.Exec(ctx, mutation, p.org, job.Scope.Actor); err != nil {
				t.Fatal(err)
			}
			frame, err := s.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
			if frame != nil {
				rollbackReadmodelWork(frame)
				t.Fatal("revoked authority returned an open frame")
			}
			requireHistoricalSQLState(t, err, "42501")
			jobs, size := historicalBudget(t, s, p.org)
			if jobs != 1 || size != 1<<20 {
				t.Fatal("authorization refusal released ciphertext quota before cleanup", jobs, size)
			}
		})
	}
}

func TestHistoricalAuthorityWorkerEntryRejectsRuntimeWrongTenantAndStaleLease(t *testing.T) {
	p, s := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	job := historicalAcceptedWorkerJob(t, p, s, 240, false)
	for _, statement := range []string{
		`SELECT public.historical_worker_authority($1,$2,$3)`,
		`SELECT public.historical_authority_scope($1,$2,'events',now()-interval '1 day',now(),false,false) WHERE $3::uuid IS NOT NULL`,
	} {
		runtime := historicalRuntimeTx(t, p.observabilityFixture, true)
		_, err := runtime.Exec(ctx, statement, p.org, job.Scope.Job, job.Lease)
		requireHistoricalSQLState(t, err, "42501")
		rollbackReadmodelWork(runtime)
	}
	for _, test := range []struct {
		org, lease string
		barrier    bool
	}{
		{p.org, job.Lease, false},
		{historicalTestID(999), job.Lease, true},
		{p.org, historicalTestID(998), true},
	} {
		tx, err := s.begin(ctx, test.org)
		if err != nil {
			t.Fatal(err)
		}
		if test.barrier {
			if err = sharedBarrier(ctx, tx, test.org, true); err != nil {
				t.Fatal(err)
			}
		}
		_, err = tx.Exec(ctx, `SELECT public.historical_worker_authority($1,$2,$3)`, test.org, job.Scope.Job, test.lease)
		requireHistoricalSQLState(t, err, "42501")
		rollbackReadmodelWork(tx)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job); err != nil {
		t.Fatal(err)
	}
	_, err := s.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	requireHistoricalSQLState(t, err, "42501")
	takeover, err := s.claim(ctx, p.org, historicalTestID(242))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	requireHistoricalSQLState(t, err, "42501")
	frame, err := s.beginAuthorizedFrame(ctx, takeover, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal("new lease did not regain authority", err)
	}
	rollbackReadmodelWork(frame)
}

func TestHistoricalAuthorityWorkerPublicationSharesPolicyFrameAndRollsBackAtomically(t *testing.T) {
	p, s := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	job := historicalAcceptedWorkerJob(t, p, s, 250, false)
	frame, err := s.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	scope := job.Scope
	scope.Purpose = "result"
	result, err := sealHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), scope, []byte(`{"rows":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err = s.appendPageTx(ctx, frame, scope, job.Lease, result, nil, true); err != nil {
		t.Fatal(err)
	}
	if err = frame.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var state string
	var pages, stored int
	if err = p.admin.QueryRow(ctx, `SELECT state,page_count,(SELECT count(*) FROM public.historical_pages WHERE organization_id=$1 AND job_id=$2) FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job).Scan(&state, &pages, &stored); err != nil || state != "running" || pages != 0 || stored != 0 {
		t.Fatal("rollback left a completed or partially published result", state, pages, stored, err)
	}
	frame, err = s.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.appendPageTx(ctx, frame, scope, job.Lease, result, nil, true); err != nil {
		t.Fatal(err)
	}
	// The worker intentionally holds the sole owner-pool connection. A policy
	// writer uses the independent application pool, as in an actual deployment.
	writer, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if err = boundStorageTransaction(ctx, writer); err != nil {
		t.Fatal(err)
	}
	_, err = writer.Exec(ctx, `UPDATE public.settings SET require_mfa=NOT require_mfa WHERE organization_id=$1`, p.org)
	requireHistoricalSQLState(t, err, "55P03")
	rollbackReadmodelWork(writer)
	if err = frame.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	read := historicalRuntimeTx(t, p.observabilityFixture, true)
	stamp, err := historicalAuthorityFingerprint(ctx, read, p.a.config.RuntimeRole, job.Query, hash(p.sessions["owner"].Value))
	if err != nil {
		t.Fatal(err)
	}
	var actual []byte
	if err = read.QueryRow(ctx, `SELECT public.historical_job_page($1,$2,$3,0,$4)`, p.org, job.Scope.Job, hash(p.sessions["owner"].Value), stamp).Scan(&actual); err != nil || !bytes.Equal(actual, result) {
		t.Fatal("committed frame did not publish its exact authorized ciphertext", err)
	}
}

func TestHistoricalAuthorityWorkerHelperGrantWeakeningRefusesRestartAndMutation(t *testing.T) {
	p, s := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	job := historicalAcceptedWorkerJob(t, p, s, 260, false)
	body := historicalPrivacyChangeBody(t, p)
	if _, err := p.admin.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.historical_authority_scope(uuid,uuid,text,timestamptz,timestamptz,boolean,boolean) TO `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err := initializeHistoricalAuthority(ctx, p.admin); err == nil {
		t.Fatal("restart accepted a raw runtime authority helper grant")
	}
	if frame, err := s.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole); err == nil || frame != nil {
		t.Fatal("worker accepted a weakened authority helper", err)
	}
	requireHTTP(t, p.as("owner", "PUT", "/api/privacy", body), 503)
}
