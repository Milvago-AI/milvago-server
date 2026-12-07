package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func newHistoricalAPIFixture(t *testing.T) (*observabilityFixture, *historicalJobStore) {
	t.Helper()
	f, s, _ := newHistoricalJobFixture(t)
	for range 2 {
		if err := initializeHistoricalJobAPI(context.Background(), s.pool, f.a.config.RuntimeRole); err != nil {
			t.Fatal("restricted historical API could not initialize or resume", err)
		}
	}
	return f, s
}

func historicalRuntimeTx(t *testing.T, f *observabilityFixture, barrier bool) pgx.Tx {
	t.Helper()
	ctx := context.Background()
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rollbackReadmodelWork(tx) })
	if err = boundStorageTransaction(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if barrier {
		if err = sharedBarrier(ctx, tx, f.org, true); err != nil {
			t.Fatal(err)
		}
	}
	return tx
}

func historicalPrepareThroughAPI(ctx context.Context, tx pgx.Tx, scope historicalArtifactContext, created time.Time, request []byte, reserved int64, query historicalQuery, session []byte) error {
	_, err := tx.Exec(ctx, `SELECT public.prepare_historical_job($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, scope.Organization, scope.Job, scope.KeyID, scope.Authority, created, request, reserved, query.Family, query.From, query.Until, query.Content, query.Identity, session)
	return err
}

func requireHistoricalSQLState(t *testing.T, err error, code string) {
	t.Helper()
	var state interface{ SQLState() string }
	if !errors.As(err, &state) || state.SQLState() != code {
		t.Fatal("historical SQL refusal did not use its expected boundary", code, err)
	}
}

func TestHistoricalJobsAPIRestrictedPrepareStatusAndCiphertextPage(t *testing.T) {
	f, s := newHistoricalAPIFixture(t)
	ctx := context.Background()
	scope, created, request := historicalTestRequest(t, f, 120)
	query := historicalTestQuery(created)
	digest := hash(f.owner.Value)
	tx := historicalRuntimeTx(t, f, true)
	for range 2 {
		if err := historicalPrepareThroughAPI(ctx, tx, scope, created, request, 1<<20, query, digest); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if count, size := historicalBudget(t, s, f.org); count != 1 || size != 1<<20 {
		t.Fatal("API retry duplicated reservation", count, size)
	}
	lease := historicalTestID(121)
	if _, err := s.claim(ctx, f.org, lease); err != nil {
		t.Fatal(err)
	}
	scope.Purpose = "result"
	cipher, err := sealHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), scope, []byte(`{"rows":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err = s.appendPage(ctx, scope, lease, cipher, nil, true); err != nil {
		t.Fatal(err)
	}
	tx = historicalRuntimeTx(t, f, true)
	var wire []byte
	if err = tx.QueryRow(ctx, `SELECT public.historical_job_status($1,$2,$3)`, f.org, scope.Job, digest).Scan(&wire); err != nil {
		t.Fatal(err)
	}
	var status struct {
		Actor, State string
		Pages        int
		Request      []byte `json:"request_cipher"`
	}
	if err = json.Unmarshal(wire, &status); err != nil || status.Actor != f.user || status.State != "complete" || status.Pages != 1 || !bytes.Equal(status.Request, request) {
		t.Fatal("restricted status changed its actor or durable request", err)
	}
	var result []byte
	if err = tx.QueryRow(ctx, `SELECT public.historical_job_page($1,$2,$3,0,$4)`, f.org, scope.Job, digest, scope.Authority).Scan(&result); err != nil || !bytes.Equal(result, cipher) {
		t.Fatal("restricted page did not return exact ciphertext", err)
	}
	if err = tx.QueryRow(ctx, `SELECT public.historical_job_page($1,$2,$3,0,repeat('9',64))`, f.org, scope.Job, digest).Scan(&result); err != nil || result != nil {
		t.Fatal("page ignored its expected authority", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	tx = historicalRuntimeTx(t, f, true)
	_, err = tx.Exec(ctx, `SELECT public.historical_job_actor($1,$2,'events',false,false)`, f.org, digest)
	requireHistoricalSQLState(t, err, "42501")
	for _, table := range []string{"historical_jobs", "historical_pages", "historical_budget", "historical_tenants"} {
		if _, err = f.a.db.Exec(ctx, `SELECT * FROM public.`+table); err == nil {
			t.Fatal("API entry granted raw storage access", table)
		}
	}
}

func TestHistoricalJobsAPIRequiresPrivacyBarrierLiveSessionAndCurrentPermissions(t *testing.T) {
	f, s := newHistoricalAPIFixture(t)
	ctx := context.Background()
	scope, created, request := historicalTestRequest(t, f, 130)
	query := historicalTestQuery(created)
	digest := hash(f.owner.Value)
	tx := historicalRuntimeTx(t, f, false)
	requireHistoricalSQLState(t, historicalPrepareThroughAPI(ctx, tx, scope, created, request, 1<<20, query, digest), "42501")
	rollbackReadmodelWork(tx)
	tx = historicalRuntimeTx(t, f, true)
	if err := historicalPrepareThroughAPI(ctx, tx, scope, created, request, 1<<20, query, digest); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `UPDATE public.sessions SET identity_expires_at=clock_timestamp()-interval '1 second' WHERE token_hash=$1`, digest); err != nil {
		t.Fatal(err)
	}
	tx = historicalRuntimeTx(t, f, true)
	var wire []byte
	err := tx.QueryRow(ctx, `SELECT public.historical_job_status($1,$2,$3)`, f.org, scope.Job, digest).Scan(&wire)
	requireHistoricalSQLState(t, err, "42501")
	rollbackReadmodelWork(tx)
	if _, err = f.admin.Exec(ctx, `UPDATE public.sessions SET identity_expires_at=clock_timestamp()+interval '1 hour' WHERE token_hash=$1`, digest); err != nil {
		t.Fatal(err)
	}
	if _, err = f.admin.Exec(ctx, `INSERT INTO public.roles(organization_id,name,permissions) VALUES($1,'history-no-rights',ARRAY[]::text[]); UPDATE public.memberships SET role='history-no-rights' WHERE organization_id=$1 AND user_id=$2`, pgx.QueryExecModeSimpleProtocol, f.org, f.user); err != nil {
		t.Fatal(err)
	}
	tx = historicalRuntimeTx(t, f, true)
	err = tx.QueryRow(ctx, `SELECT public.historical_job_status($1,$2,$3)`, f.org, scope.Job, digest).Scan(&wire)
	requireHistoricalSQLState(t, err, "42501")
	rollbackReadmodelWork(tx)
	if count, size := historicalBudget(t, s, f.org); count != 1 || size != 1<<20 {
		t.Fatal("authorization refusal changed quota", count, size)
	}
}

func TestHistoricalJobsAPISensitiveScopeNeedsFreshMFAAndCannotChangeOnRetry(t *testing.T) {
	f, _ := newHistoricalAPIFixture(t)
	ctx := context.Background()
	scope, created, _ := historicalTestRequest(t, f, 140)
	query := historicalTestQuery(created)
	query.Content = true
	query.Identity = true
	payload, err := json.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	request, err := sealHistoricalArtifact(created, bytes.Repeat([]byte{71}, 32), scope, payload)
	if err != nil {
		t.Fatal(err)
	}
	digest := hash(f.owner.Value)
	tx := historicalRuntimeTx(t, f, true)
	requireHistoricalSQLState(t, historicalPrepareThroughAPI(ctx, tx, scope, created, request, 1<<20, query, digest), "42501")
	rollbackReadmodelWork(tx)
	if _, err = f.admin.Exec(ctx, `UPDATE public.sessions SET mfa_verified_at=clock_timestamp() WHERE token_hash=$1`, digest); err != nil {
		t.Fatal(err)
	}
	tx = historicalRuntimeTx(t, f, true)
	if err = historicalPrepareThroughAPI(ctx, tx, scope, created, request, 1<<20, query, digest); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	changed := query
	changed.Content = false
	tx = historicalRuntimeTx(t, f, true)
	requireHistoricalSQLState(t, historicalPrepareThroughAPI(ctx, tx, scope, created, request, 1<<20, changed, digest), "22023")
	rollbackReadmodelWork(tx)
	if _, err = f.admin.Exec(ctx, `UPDATE public.sessions SET mfa_verified_at=clock_timestamp()-interval '6 minutes' WHERE token_hash=$1`, digest); err != nil {
		t.Fatal(err)
	}
	tx = historicalRuntimeTx(t, f, true)
	var wire []byte
	err = tx.QueryRow(ctx, `SELECT public.historical_job_status($1,$2,$3)`, f.org, scope.Job, digest).Scan(&wire)
	requireHistoricalSQLState(t, err, "42501")
}

func TestHistoricalJobsAPIAlteredAuthorityRefusesOwnerWorkAndRestart(t *testing.T) {
	f, s := newHistoricalAPIFixture(t)
	ctx := context.Background()
	if _, err := f.admin.Exec(ctx, `ALTER FUNCTION public.historical_job_status(uuid,uuid,bytea) SECURITY INVOKER`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.claim(ctx, f.org, historicalTestID(150)); err == nil {
		t.Fatal("worker trusted an altered API authority")
	}
	if _, err := openHistoricalJobStorage(ctx, s.pool, nil); err == nil {
		t.Fatal("restart silently repaired altered authority")
	}
	if _, err := f.admin.Exec(ctx, `ALTER FUNCTION public.historical_job_status(uuid,uuid,bytea) SECURITY DEFINER; GRANT EXECUTE ON FUNCTION public.historical_job_actor(uuid,bytea,text,boolean,boolean) TO PUBLIC`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.claim(ctx, f.org, historicalTestID(150)); err == nil {
		t.Fatal("worker trusted public access to an internal helper")
	}
}

func TestHistoricalJobsAPIOtherActorCannotReadOrCancelKnownJob(t *testing.T) {
	f, s := newHistoricalAPIFixture(t)
	ctx := context.Background()
	scope, created, request := historicalTestRequest(t, f, 160)
	if err := s.create(ctx, scope, created, request, 1<<20, historicalTestQuery(created)); err != nil {
		t.Fatal(err)
	}
	var other string
	if err := f.admin.QueryRow(ctx, `INSERT INTO public.users(subject,email,display_name) VALUES('synthetic-other-history','other@example.test','Synthetic other') RETURNING id`).Scan(&other); err != nil {
		t.Fatal(err)
	}
	otherDigest := hash("synthetic-other-history-session")
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.memberships(organization_id,user_id,role) VALUES($1,$2,'owner');
 INSERT INTO public.sessions(token_hash,user_id,organization_id,csrf_token,encrypted_tokens,mfa,expires_at,identity_expires_at)
 VALUES($3,$2,$1,'synthetic-csrf',decode('0102','hex'),true,clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, pgx.QueryExecModeSimpleProtocol, f.org, other, otherDigest); err != nil {
		t.Fatal(err)
	}
	tx := historicalRuntimeTx(t, f, true)
	var wire []byte
	if err := tx.QueryRow(ctx, `SELECT public.historical_job_status($1,$2,$3)`, f.org, scope.Job, otherDigest).Scan(&wire); err != nil || wire != nil {
		t.Fatal("another fully privileged actor read a known job", err)
	}
	if _, err := tx.Exec(ctx, `SELECT public.cancel_historical_job($1,$2,$3)`, f.org, scope.Job, otherDigest); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	job, err := s.claim(ctx, f.org, historicalTestID(161))
	if err != nil || job.Scope.Actor != f.user {
		t.Fatal("another actor cancelled or replaced the job", err)
	}
	scope.Purpose = "result"
	cipher := bytes.Repeat([]byte{52}, 40)
	if err = s.appendPage(ctx, scope, historicalTestID(161), cipher, nil, true); err != nil {
		t.Fatal(err)
	}
	tx = historicalRuntimeTx(t, f, true)
	if err = tx.QueryRow(ctx, `SELECT public.historical_job_page($1,$2,$3,0,$4)`, f.org, scope.Job, otherDigest, scope.Authority).Scan(&wire); err != nil || wire != nil {
		t.Fatal("another actor read a completed result", err)
	}
	if _, err = tx.Exec(ctx, `SELECT public.cancel_historical_job($1,$2,$3)`, f.org, scope.Job, otherDigest); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := s.readPage(ctx, scope); err != nil || !bytes.Equal(got, cipher) {
		t.Fatal("another actor cancelled a completed result", err)
	}
}

func TestHistoricalJobsAPIConcurrentAdmissionReservesOnlyAcceptedJobs(t *testing.T) {
	f, s := newHistoricalAPIFixture(t)
	ctx := context.Background()
	type input struct {
		scope   historicalArtifactContext
		created time.Time
		request []byte
	}
	inputs := make([]input, 8)
	for i := range inputs {
		inputs[i].scope, inputs[i].created, inputs[i].request = historicalTestRequest(t, f, 170+i)
	}
	var group sync.WaitGroup
	results := make(chan error, 8)
	for _, in := range inputs {
		group.Add(1)
		go func() {
			defer group.Done()
			tx, err := tenantTx(ctx, f.a.db, f.org)
			if err != nil {
				results <- err
				return
			}
			defer rollbackReadmodelWork(tx)
			if err = boundStorageTransaction(ctx, tx); err == nil {
				err = sharedBarrier(ctx, tx, f.org, true)
			}
			if err == nil {
				err = historicalPrepareThroughAPI(ctx, tx, in.scope, in.created, in.request, 1<<20, historicalTestQuery(in.created), hash(f.owner.Value))
			}
			if err == nil {
				err = tx.Commit(ctx)
			}
			results <- err
		}()
	}
	group.Wait()
	close(results)
	accepted, refused := 0, 0
	for err := range results {
		if err == nil {
			accepted++
			continue
		}
		var state interface{ SQLState() string }
		if errors.As(err, &state) && state.SQLState() == "53300" {
			refused++
		} else {
			t.Fatal("unexpected concurrent SQL admission failure", err)
		}
	}
	if accepted != 2 || refused != 6 {
		t.Fatal("SQL admission exceeded actor quota", accepted, refused)
	}
	if count, size := historicalBudget(t, s, f.org); count != 2 || size != 2<<20 {
		t.Fatal("SQL budget disagrees with accepted requests", count, size)
	}
}
