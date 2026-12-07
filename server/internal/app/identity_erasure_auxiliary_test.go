package app

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func initializeFixtureIdentityAuxiliary(t *testing.T, p *projectionFixture) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for range 2 {
		if err = initializeIdentityErasureAuxiliary(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER identity_erasure_saved_filter_fence ON public.shadow_saved_filters;
 DROP FUNCTION public.fence_erasing_saved_filter_subject(); DROP TABLE public.identity_erasure_auxiliary_progress`); err != nil {
			t.Error(err)
		}
	})
}

func advanceFixtureIdentityLocalPhase(t *testing.T, p *projectionFixture) {
	t.Helper()
	requireHTTP(t, p.as("owner", "DELETE", "/api/subjects/"+p.subject, nil), 202)
	for range 32 {
		pass, err := processIdentityErasureLocalBatch(context.Background(), p.admin, p.org, p.subject, 5000)
		if err != nil || pass.Waiting {
			t.Fatal("local source/disclosure setup failed", pass, err)
		}
		if pass.Phase == "other_artifacts" {
			return
		}
	}
	t.Fatal("local source/disclosure did not drain")
}

func seedFixtureIdentityAuxiliary(t *testing.T, p *projectionFixture) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `INSERT INTO public.aggregate_reports(organization_id,week_start,configuration_revision,k,report,expires_at)
 SELECT $1,(date_trunc('week',clock_timestamp(),'UTC')-n*interval '7 days')::date,1,5,'{"cells":[]}'::jsonb,clock_timestamp()+interval '365 days'
 FROM generate_series(1,3)n`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.shadow_saved_filters(organization_id,id,user_id,name,filters)
 SELECT $1,lpad(n::text,32,'0')::uuid,s.user_id,'Synthetic auxiliary filter',
 CASE WHEN n=0 OR n>=258 THEN jsonb_build_object('actor_id',jsonb_build_array(CASE WHEN n=259 THEN upper($2::text) ELSE $2::text END))
 ELSE jsonb_build_object('tool',jsonb_build_array('chrome')) END
 FROM public.sessions s CROSS JOIN generate_series(0,259)n WHERE s.token_hash=$3`, p.org, p.subject, hash(p.sessions["owner"].Value)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestIdentityErasureAPIAuxiliarySeeksUnrelatedFiltersAndKeepsPendingAuthority(t *testing.T) {
	p := newIdentityMaintenanceScanFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	initializeFixtureIdentityAuxiliary(t, p)
	seedFixtureIdentityAuxiliary(t, p)
	advanceFixtureIdentityLocalPhase(t, p)
	for range 3 {
		pass, err := processIdentityAuxiliaryErasureBatch(ctx, p.admin, p.org, p.subject, 1)
		if err != nil || pass.Waiting || pass.Reports != 1 || pass.Filters != 0 || pass.Exhausted || pass.Examined != 0 {
			t.Fatal("report invalidation exceeded one committed row", pass, err)
		}
	}
	var matched, examined int64
	complete := false
	for range 5 {
		pass, err := processIdentityAuxiliaryErasureBatch(ctx, p.admin, p.org, p.subject, 128)
		if err != nil || pass.Waiting || pass.Examined > 128 || pass.Filters+pass.Reports > 128 {
			t.Fatal("auxiliary filter scan lost its bound", pass, err)
		}
		matched += pass.Filters
		examined += int64(pass.Examined)
		if pass.Exhausted {
			complete = true
			break
		}
	}
	if !complete || matched != 3 || examined != 260 {
		t.Fatal("bounded seek skipped zero, uppercase subject or the unrelated prefix", complete, matched, examined)
	}
	var safe bool
	if err := p.admin.QueryRow(ctx, `SELECT phase='other_artifacts' AND lease_until<=clock_timestamp()
 AND (SELECT count(*)=257 FROM public.shadow_saved_filters WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.aggregate_reports WHERE organization_id=$1)
 AND EXISTS(SELECT 1 FROM public.collaborators WHERE organization_id=$1 AND id=$2 AND subject<>'')
 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&safe); err != nil || !safe {
		t.Fatal("auxiliary erasure changed unrelated filters or removed completion hold", safe, err)
	}
	var before, after string
	query := `SELECT to_jsonb(j)::text FROM public.conversation_erasure_jobs j WHERE organization_id=$1 AND subject_id=$2`
	if err := p.admin.QueryRow(ctx, query, p.org, p.subject).Scan(&before); err != nil {
		t.Fatal(err)
	}
	pass, err := processIdentityAuxiliaryErasureBatch(ctx, p.admin, p.org, p.subject, 1)
	if err != nil || !pass.Exhausted || pass.Reports != 0 || pass.Filters != 0 {
		t.Fatal("completed auxiliary retry was not idempotent", pass, err)
	}
	if err = p.admin.QueryRow(ctx, query, p.org, p.subject).Scan(&after); err != nil || before != after {
		t.Fatal("idempotent auxiliary retry changed durable job authority", err)
	}
	response := p.as("owner", "GET", "/api/subjects/"+p.subject+"/erasure", nil)
	requireHTTP(t, response, 200)
	var status map[string]any
	if err = json.Unmarshal(response.Body.Bytes(), &status); err != nil || status["status"] != "pending" || status["step"] != "associated_data" {
		t.Fatal("auxiliary progress claimed final completion", err)
	}
}

func TestIdentityErasureAPIAuxiliaryDatabaseFenceRejectsOldWriterAndNewAPIReferences(t *testing.T) {
	p := newIdentityMaintenanceScanFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	initializeFixtureIdentityAuxiliary(t, p)
	criteria := map[string]any{"actor_id": []string{strings.ToUpper(p.subject)}}
	body := map[string]any{"name": "Synthetic pending identity filter", "criteria": criteria}
	response := p.as("owner", "POST", "/api/shadow/filters", body)
	requireHTTP(t, response, 201)
	var saved map[string]string
	if err := json.Unmarshal(response.Body.Bytes(), &saved); err != nil || saved["id"] == "" {
		t.Fatal("save fixture did not create its subject reference", err)
	}
	requireHTTP(t, p.as("owner", "DELETE", "/api/subjects/"+p.subject, nil), 202)
	requireHTTP(t, p.as("owner", "POST", "/api/shadow/filters", body), 409)
	requireHTTP(t, p.as("owner", "PUT", "/api/shadow/filters/"+saved["id"], body), 409)
	tx := identityBindingRuntimeTx(t, p)
	_, err := tx.Exec(ctx, `INSERT INTO public.shadow_saved_filters(organization_id,user_id,name,filters)
 SELECT $1,user_id,'Synthetic old serving writer',jsonb_build_object('actor_id',jsonb_build_array(upper($2::text)))
 FROM public.sessions WHERE token_hash=$3`, p.org, p.subject, hash(p.sessions["owner"].Value))
	rollbackReadmodelWork(tx)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "55000" || failure.ConstraintName != "milvago_identity_erasure_pending" {
		t.Fatal("direct old writer bypassed pending erasure fence", err)
	}
	requireHTTP(t, p.as("owner", "POST", "/api/shadow/filters", map[string]any{"name": "Synthetic unrelated filter", "criteria": map[string]any{"actor_id": []string{"unknown"}}}), 201)
	requireHTTP(t, p.as("owner", "POST", "/api/shadow/filters", map[string]any{"name": "Synthetic invalid field", "criteria": map[string]any{"actor_id": map[string]any{"image": "image/png"}}}), 400)
}

func TestIdentityErasureAPIAuxiliaryLateAuditFailureRollsBackRowsCursorAndJob(t *testing.T) {
	p := newIdentityMaintenanceScanFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	initializeFixtureIdentityAuxiliary(t, p)
	seedFixtureIdentityAuxiliary(t, p)
	advanceFixtureIdentityLocalPhase(t, p)
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_auxiliary_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN IF NEW.action='identity.erasure.auxiliary.artifacts' THEN RAISE EXCEPTION 'synthetic auxiliary audit failure'; END IF; RETURN NEW; END $f$;
 CREATE TRIGGER synthetic_auxiliary_audit_failure BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.synthetic_auxiliary_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER IF EXISTS synthetic_auxiliary_audit_failure ON public.audit; DROP FUNCTION IF EXISTS public.synthetic_auxiliary_audit_failure()`); err != nil {
			t.Error(err)
		}
	})
	var before, after string
	query := `SELECT to_jsonb(j)::text FROM public.conversation_erasure_jobs j WHERE organization_id=$1 AND subject_id=$2`
	if err := p.admin.QueryRow(ctx, query, p.org, p.subject).Scan(&before); err != nil {
		t.Fatal(err)
	}
	pass, err := processIdentityAuxiliaryErasureBatch(ctx, p.admin, p.org, p.subject, 4)
	if err == nil || pass != (identityAuxiliaryErasurePass{}) {
		t.Fatal("failed auxiliary transaction retained provisional progress", pass, err)
	}
	var intact bool
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*)=3 FROM public.aggregate_reports WHERE organization_id=$1)
 AND (SELECT count(*)=260 FROM public.shadow_saved_filters WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.identity_erasure_auxiliary_progress WHERE organization_id=$1 AND subject_id=$2)`, p.org, p.subject).Scan(&intact); err != nil || !intact {
		t.Fatal("late audit failure kept partially erased rows or cursor", intact, err)
	}
	if err = p.admin.QueryRow(ctx, query, p.org, p.subject).Scan(&after); err != nil || before != after {
		t.Fatal("late audit failure changed the durable job", err)
	}
	if _, err = p.admin.Exec(ctx, `DROP TRIGGER synthetic_auxiliary_audit_failure ON public.audit; DROP FUNCTION public.synthetic_auxiliary_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	pass, err = processIdentityAuxiliaryErasureBatch(ctx, p.admin, p.org, p.subject, 4)
	if err != nil || pass.Reports != 3 || pass.Examined != 1 || pass.Filters != 1 || pass.Exhausted {
		t.Fatal("auxiliary retry failed exact zero-key checkpoint", pass, err)
	}
}

func TestIdentityErasureAPIAuxiliaryValidatesBoundsBeforeConnecting(t *testing.T) {
	const scope = "a8350000-0000-4000-8000-000000000001"
	for _, maximum := range []int{-1, 0, 5001, 1000000} {
		if _, err := processIdentityAuxiliaryErasureBatch(context.Background(), nil, scope, scope, maximum); err == nil {
			t.Fatal("invalid auxiliary bound reached database", maximum)
		}
	}
	for _, scope := range []string{"", "image/png", "{}"} {
		if _, err := processIdentityAuxiliaryErasureBatch(context.Background(), nil, scope, scope, 1); err == nil {
			t.Fatal("invalid auxiliary identity reached database")
		}
	}
}

func TestIdentityErasureAPIAuxiliaryRefusesBusyRowsUnknownAuthorityAndRestrictedRoles(t *testing.T) {
	p := newIdentityMaintenanceScanFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	initializeFixtureIdentityAuxiliary(t, p)
	seedFixtureIdentityAuxiliary(t, p)
	requireHTTP(t, p.as("owner", "DELETE", "/api/subjects/"+p.subject, nil), 202)
	pass, err := processIdentityAuxiliaryErasureBatch(ctx, p.admin, p.org, p.subject, 1)
	if err != nil || !pass.Waiting {
		t.Fatal("auxiliary worker claimed the source phase", pass, err)
	}
	advanceFixtureIdentityLocalPhase(t, p)
	connection, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	holder, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	var held string
	if err = holder.QueryRow(ctx, `SELECT week_start::text FROM public.aggregate_reports WHERE organization_id=$1 ORDER BY week_start LIMIT 1 FOR UPDATE`, p.org).Scan(&held); err != nil {
		t.Fatal(err)
	}
	pass, err = processIdentityAuxiliaryErasureBatch(ctx, p.admin, p.org, p.subject, 1)
	if err != nil || !pass.Waiting || pass.Reports != 0 {
		t.Fatal("busy aggregate report was skipped or provisionally deleted", pass, err)
	}
	rollbackReadmodelWork(holder)
	if _, err = processIdentityAuxiliaryErasureBatch(ctx, p.a.db, p.org, p.subject, 1); err == nil {
		t.Fatal("serving role acquired auxiliary storage-owner authority")
	}
	owner, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	if _, err = owner.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.fence_erasing_saved_filter_subject() TO milvago_lookup`); err != nil {
		t.Fatal(err)
	}
	if err = initializeIdentityErasureAuxiliary(ctx, owner, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("auxiliary initializer accepted unknown function authority")
	}
	rollbackReadmodelWork(owner)
	if _, err = p.admin.Exec(ctx, `CREATE TABLE public.synthetic_auxiliary_dependency (
 organization_id uuid NOT NULL,filter_id uuid NOT NULL,
 FOREIGN KEY(organization_id,filter_id) REFERENCES public.shadow_saved_filters(organization_id,id) ON DELETE CASCADE)`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TABLE IF EXISTS public.synthetic_auxiliary_dependency`); err != nil {
			t.Error(err)
		}
	})
	if pass, err = processIdentityAuxiliaryErasureBatch(ctx, p.admin, p.org, p.subject, 1); err == nil || pass != (identityAuxiliaryErasurePass{}) {
		t.Fatal("auxiliary erasure accepted an unbounded unknown cascade", pass, err)
	}
	if _, err = p.admin.Exec(ctx, `DROP TABLE public.synthetic_auxiliary_dependency`); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE public.shadow_saved_filters DISABLE TRIGGER identity_erasure_saved_filter_fence`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `ALTER TABLE public.shadow_saved_filters ENABLE TRIGGER identity_erasure_saved_filter_fence`); err != nil {
			t.Error(err)
		}
	})
	if pass, err = processIdentityAuxiliaryErasureBatch(ctx, p.admin, p.org, p.subject, 1); err == nil || pass != (identityAuxiliaryErasurePass{}) {
		t.Fatal("auxiliary worker trusted a disabled rolling-writer fence", pass, err)
	}
}

func TestIdentityErasureAPIAuxiliaryPreservesOtherOrganizationWithSameReference(t *testing.T) {
	p := newIdentityMaintenanceScanFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	initializeFixtureIdentityAuxiliary(t, p)
	seedFixtureIdentityAuxiliary(t, p)
	var other string
	if err := p.admin.QueryRow(ctx, `INSERT INTO public.organizations(name,parent_id) VALUES('Synthetic auxiliary scope',$1) RETURNING id`, p.org).Scan(&other); err != nil {
		t.Fatal(err)
	}
	var actor string
	if err := p.admin.QueryRow(ctx, `SELECT user_id::text FROM public.sessions WHERE token_hash=$1`, hash(p.sessions["owner"].Value)).Scan(&actor); err != nil {
		t.Fatal(err)
	}
	seed, err := tenantTx(ctx, p.admin, other)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(seed)
	if err = sharedBarrier(ctx, seed, other, true); err != nil {
		t.Fatal(err)
	}
	if _, err = seed.Exec(ctx, `INSERT INTO public.shadow_saved_filters(organization_id,user_id,name,filters)
 VALUES($1,$2,'Synthetic separate scope',jsonb_build_object('actor_id',jsonb_build_array($3::text)))`, other, actor, p.subject); err != nil {
		t.Fatal(err)
	}
	if _, err = seed.Exec(ctx, `INSERT INTO public.aggregate_reports(organization_id,week_start,configuration_revision,k,report,expires_at)
 VALUES($1,'2026-01-05',1,5,'{"cells":[]}',clock_timestamp()+interval '365 days')`, other); err != nil {
		t.Fatal(err)
	}
	if err = seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	advanceFixtureIdentityLocalPhase(t, p)
	done := false
	for range 8 {
		pass, err := processIdentityAuxiliaryErasureBatch(ctx, p.admin, p.org, p.subject, 5000)
		if err != nil || pass.Waiting {
			t.Fatal(pass, err)
		}
		if pass.Exhausted {
			done = true
			break
		}
	}
	if !done {
		t.Fatal("auxiliary scope did not drain its own rows")
	}
	read, err := tenantTx(ctx, p.admin, other)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(read)
	var preserved bool
	if err = read.QueryRow(ctx, `SELECT (SELECT count(*)=1 FROM public.shadow_saved_filters WHERE organization_id=$1)
 AND (SELECT count(*)=1 FROM public.aggregate_reports WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.identity_erasure_auxiliary_progress WHERE organization_id=$1)`, other).Scan(&preserved); err != nil || !preserved {
		t.Fatal("auxiliary erasure crossed its organization boundary", preserved, err)
	}
}

func TestIdentityErasureAPIAuxiliaryConcurrentWorkersPinDependenciesBeforeDeleting(t *testing.T) {
	p := newIdentityMaintenanceScanFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	initializeFixtureIdentityAuxiliary(t, p)
	seedFixtureIdentityAuxiliary(t, p)
	advanceFixtureIdentityLocalPhase(t, p)
	cfg := p.admin.Config().Copy()
	cfg.MaxConns, cfg.MinConns = 2, 0
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_auxiliary_dependency_pin() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN
 IF (SELECT count(DISTINCT relation) FROM pg_locks WHERE pid=pg_backend_pid() AND granted AND mode='RowExclusiveLock'
 AND relation IN('public.aggregate_reports'::regclass,'public.shadow_saved_filters'::regclass))<>2 THEN
 RAISE EXCEPTION 'synthetic unpinned auxiliary dependency'; END IF;
 RETURN OLD; END $f$;
 CREATE TRIGGER synthetic_auxiliary_dependency_pin BEFORE DELETE ON public.aggregate_reports FOR EACH ROW EXECUTE FUNCTION public.synthetic_auxiliary_dependency_pin()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER synthetic_auxiliary_dependency_pin ON public.aggregate_reports; DROP FUNCTION public.synthetic_auxiliary_dependency_pin()`); err != nil {
			t.Error(err)
		}
	})
	var before int64
	if err := p.admin.QueryRow(ctx, `SELECT reference_count FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&before); err != nil {
		t.Fatal(err)
	}
	type result struct {
		pass identityAuxiliaryErasurePass
		err  error
	}
	var removed int64
	done := false
	for range 16 {
		results := make(chan result, 2)
		for range 2 {
			go func() {
				pass, err := processIdentityAuxiliaryErasureBatch(ctx, pool, p.org, p.subject, 64)
				results <- result{pass, err}
			}()
		}
		joined := []result{<-results, <-results}
		for _, r := range joined {
			if r.err != nil || r.pass.Reports+r.pass.Filters > 64 || r.pass.Examined > 64 {
				t.Fatal("concurrent auxiliary worker lost its transaction/batch contract", r.pass, r.err)
			}
			removed += r.pass.Reports + r.pass.Filters
			done = done || r.pass.Exhausted
		}
		if done {
			break
		}
	}
	var after int64
	if err := p.admin.QueryRow(ctx, `SELECT reference_count FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&after); err != nil || !done || removed != 6 || after-before != 6 {
		t.Fatal("concurrent auxiliary workers duplicated/lost removals or progress", done, removed, after-before, err)
	}
}
