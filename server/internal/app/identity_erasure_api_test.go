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
)

func initializeFixtureIdentityErasureAPI(t *testing.T, p *projectionFixture) {
	t.Helper()
	prepareFixtureIdentitySubjectViewIndex(t, p)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for range 2 {
		if err = initializeIdentityErasureAPI(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION public.request_identity_erasure(uuid,uuid),public.identity_erasure_status(uuid,uuid),public.identity_erasure_pending(uuid,uuid),public.purge_expired_identity_bindings(uuid,integer),public.purge_unreferenced_identity_subjects(uuid,integer,integer); DROP TABLE public.identity_subject_gc_cursor`); err != nil {
			t.Error(err)
		}
	})
}

func TestIdentityErasureAPIRequestsDurableJobAndReportsPendingWithoutFalseCompletion(t *testing.T) {
	p, _, _ := newIdentityBindingIngestFixture(t)
	ctx := context.Background()
	initializeFixtureIdentityErasureAPI(t, p)
	recordFixtureIdentityBinding(t, p, p.subject)
	var before, after int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND collaborator_id=$2`, p.org, p.subject).Scan(&before); err != nil || before < 1 {
		t.Fatal(before, err)
	}
	var job string
	for range 2 {
		response := p.as("owner", "DELETE", "/api/subjects/"+p.subject, nil)
		requireHTTP(t, response, 202)
		var body struct{ JobID, Status string }
		var raw map[string]string
		if err := json.Unmarshal(response.Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		body.JobID, body.Status = raw["job_id"], raw["status"]
		if !readmodelUUIDPattern.MatchString(body.JobID) || body.Status != "pending" || (job != "" && body.JobID != job) || response.Header().Get("Location") != "/api/subjects/"+p.subject+"/erasure" || strings.Contains(response.Body.String(), "erased") {
			t.Fatal("asynchronous erasure changed its identity, location or completion promise")
		}
		job = body.JobID
	}
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND collaborator_id=$2`, p.org, p.subject).Scan(&after); err != nil || before != after {
		t.Fatal("request synchronously drained an unbounded subject", before, after, err)
	}
	response := p.as("owner", "GET", "/api/subjects/"+p.subject+"/erasure", nil)
	requireHTTP(t, response, 200)
	p.scan(t, "erasure job status", response.Body.Bytes())
	var status map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &status); err != nil || status["job_id"] != job || status["status"] != "pending" || status["step"] != "events" || status["facts_removed"] != float64(0) {
		t.Fatal("status lost its durable pending checkpoint", err)
	}
	for _, field := range []string{"lease_id", "lease_until", "revision", "subject_id", "completed", "erased"} {
		if _, found := status[field]; found {
			t.Fatal("status exposed a private lease, subject or false completion field", field)
		}
	}
	requireHTTP(t, p.as("viewer", "GET", "/api/subjects/"+p.subject+"/erasure", nil), 403)
	for _, method := range []string{"DELETE", "GET"} {
		path := "/api/subjects/" + p.subject
		if method == "GET" {
			path += "/erasure"
		}
		requireHTTP(t, p.as("key", method, path, nil), 403)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.sessions SET mfa_verified_at=clock_timestamp()-interval '6 minutes' WHERE token_hash=$1`, hash(p.sessions["owner"].Value)); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, p.as("owner", "GET", "/api/subjects/"+p.subject+"/erasure", nil), 403)
	requireHTTP(t, p.as("owner", "DELETE", "/api/subjects/"+p.subject, nil), 403)
}

func TestIdentityErasureAPIPartialActivationRefusesLegacyDeletion(t *testing.T) {
	p, _, _ := newIdentityBindingIngestFixture(t)
	response := p.as("owner", "DELETE", "/api/subjects/"+p.subject, nil)
	requireHTTP(t, response, 503)
	if response.Header().Get("Retry-After") != "2" || strings.Contains(response.Body.String(), "erased") {
		t.Fatal("partial erasure API activation lost its retry or performed legacy completion")
	}
	var intact bool
	if err := p.admin.QueryRow(context.Background(), `SELECT
 EXISTS(SELECT 1 FROM public.collaborators WHERE organization_id=$1 AND id=$2)
 AND EXISTS(SELECT 1 FROM public.shadow_events WHERE organization_id=$1 AND collaborator_id=$2)
 AND NOT EXISTS(SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2)`, p.org, p.subject).Scan(&intact); err != nil || !intact {
		t.Fatal("partial API activation deleted source or identity", intact, err)
	}
}

func TestIdentityErasureAPISQLRequiresExclusiveRequestAndRejectsForeignOrUnknownGrants(t *testing.T) {
	p, projector := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	initializeFixtureIdentityErasureAPI(t, p)
	tx := identityBindingRuntimeTx(t, p)
	_, err := tx.Exec(ctx, `SELECT public.request_identity_erasure($1,$2)`, p.org, p.subject)
	rollbackReadmodelWork(tx)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "42501" {
		t.Fatal("shared-only request acquired a destructive job", err)
	}
	tx = identityBindingRuntimeTx(t, p)
	_, err = tx.Exec(ctx, `SELECT public.identity_erasure_status($1,$2)`, "a8330000-0000-4000-8000-000000000099", p.subject)
	rollbackReadmodelWork(tx)
	if !errors.As(err, &failure) || failure.Code != "42501" {
		t.Fatal("status accepted a foreign tenant context", err)
	}
	check, err := tenantTx(ctx, projector, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = check.Exec(ctx, `SELECT public.identity_erasure_status($1,$2)`, p.org, p.subject)
	rollbackReadmodelWork(check)
	if !errors.As(err, &failure) || failure.Code != "42501" {
		t.Fatal("projector acquired identity status authority", err)
	}
	owner, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	if _, err = owner.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.identity_erasure_status(uuid,uuid) TO `+pgx.Identifier{"milvago_lookup"}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = initializeIdentityErasureAPI(ctx, owner, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("identity erasure initializer accepted unknown status authority")
	}
}

func TestIdentityErasureAPIFencesLegacyWritersAndPreservesBoundedAssociationMaintenance(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	initializeFixtureIdentityErasureAPI(t, p)
	first := recordFixtureIdentityBinding(t, p, p.subject)
	for _, sql := range []string{
		`SELECT public.erase_subject_facts_with_readmodels($1,$2)`,
		`DELETE FROM public.device_collaborators WHERE organization_id=$1 AND device_id=$2`,
		`UPDATE public.device_collaborators SET bound_at=clock_timestamp() WHERE organization_id=$1 AND device_id=$2`,
		`INSERT INTO public.device_collaborators(organization_id,device_id,collaborator_id,expires_at) VALUES($1,$2,$2,clock_timestamp()+interval '8 hours') ON CONFLICT DO NOTHING`,
	} {
		tx := identityBindingRuntimeTx(t, p)
		_, err := tx.Exec(ctx, sql, p.org, p.device)
		rollbackReadmodelWork(tx)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "42501" {
			t.Fatal("old serving process retained direct erasure or binding authority", err)
		}
	}
	// Expire the complete disposable binding consistently; retention must remove
	// only its current pointer, keeping historical attribution and replay fences.
	for _, sql := range []string{`UPDATE public.identity_binding_windows SET
 bound_at=bound_at-interval '48 hours',until_at=until_at-interval '48 hours',
 binding_period=tstzrange(bound_at-interval '48 hours',until_at-interval '48 hours','[)'),
 identity_until=identity_until-interval '48 hours',expires_at=expires_at-interval '48 hours'
	WHERE organization_id=$1 AND device_id=$2`,
		`UPDATE public.device_collaborators SET bound_at=bound_at-interval '48 hours',expires_at=expires_at-interval '48 hours' WHERE organization_id=$1 AND device_id=$2`} {
		if _, err := p.admin.Exec(ctx, sql, p.org, p.device); err != nil {
			t.Fatal(err)
		}
	}
	count, err := p.a.purgeAuxiliaryBatch(ctx, p.org, "associations")
	if err != nil || count != 1 {
		t.Fatal("revoking legacy DML broke actual bounded association maintenance", count, err)
	}
	count, err = p.a.purgeAuxiliaryBatch(ctx, p.org, "associations")
	if err != nil || count != 0 {
		t.Fatal("expired current association was purged twice", count, err)
	}
	assertIdentityBindingResolution(t, p, first.Add(-48*time.Hour), p.subject, false, true)
	recordFixtureIdentityBinding(t, p, p.subject)
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	if removed, err := closeVerifiedIdentityBinding(ctx, tx, p.org, p.device); err != nil || !removed {
		t.Fatal("new checked writer failed after legacy authority was revoked", removed, err)
	}
}

func TestIdentityErasureAPIRejectsRetainedLegacyColumnAuthority(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	prepareFixtureIdentitySubjectViewIndex(t, p)
	ctx := context.Background()
	owner, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	if _, err = owner.Exec(ctx, `GRANT UPDATE(bound_at) ON public.device_collaborators TO PUBLIC`); err != nil {
		t.Fatal(err)
	}
	if err = initializeIdentityErasureAPI(ctx, owner, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("activation retained a public column-level binding writer")
	}
}

func TestIdentityErasureAPIRemovesRuntimeColumnAuthority(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	prepareFixtureIdentitySubjectViewIndex(t, p)
	ctx := context.Background()
	owner, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	if _, err = owner.Exec(ctx, `GRANT UPDATE(bound_at) ON public.device_collaborators TO `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = initializeIdentityErasureAPI(ctx, owner, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("activation could not remove a directly granted runtime column privilege", err)
	}
	var removed bool
	if err = owner.QueryRow(ctx, `SELECT NOT has_any_column_privilege($1,'public.device_collaborators','INSERT,UPDATE')`, p.a.config.RuntimeRole).Scan(&removed); err != nil || !removed {
		t.Fatal("runtime column authority survived the table-level revocation", removed, err)
	}
}

func TestIdentityErasureAPISubjectMaintenancePreservesHistoryAndPendingJobs(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	initializeFixtureIdentityErasureAPI(t, p)
	tx := identityBindingRuntimeTx(t, p)
	var subjects []string
	for _, suffix := range []string{"retained-history", "pending-job", "unreferenced", "active-reveal", "recent-consultation"} {
		id, err := p.a.associateIdentity(ctx, tx, p.org, "synthetic-gc-"+suffix, "gc@example.invalid", "Synthetic GC subject")
		if err != nil {
			t.Fatal(err)
		}
		subjects = append(subjects, id)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	recordFixtureIdentityBinding(t, p, subjects[0])
	tx = identityBindingRuntimeTx(t, p)
	if _, err := closeVerifiedIdentityBinding(ctx, tx, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.collaborators SET last_associated_at=clock_timestamp()-interval '1096 days' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.conversation_erasure_jobs VALUES($1,$2,gen_random_uuid(),'other_artifacts','00000000-0000-0000-0000-000000000000','1970-01-01 UTC',1,0,0,0,clock_timestamp(),clock_timestamp())`, p.org, subjects[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.identity_reveals(organization_id,session_hash,actor_id,collaborator_id,privacy_revision,expires_at)
 VALUES($1,$2,$3,$4,1,clock_timestamp()+interval '15 minutes')`, p.org, hash(p.sessions["owner"].Value), p.user, subjects[3]); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.subject_views(organization_id,actor_id,subject,view,last_at) VALUES($1,$2,$3,'synthetic-gc',clock_timestamp())`, p.org, p.user, subjects[4]); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`DELETE FROM public.collaborators WHERE organization_id=$1 AND id=$2`,
		`SELECT public.purge_unreferenced_identity_subjects($1,90,5000) WHERE $2::uuid IS NOT NULL`,
	} {
		tx = identityBindingRuntimeTx(t, p)
		_, err := tx.Exec(ctx, statement, p.org, subjects[2])
		rollbackReadmodelWork(tx)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "42501" {
			t.Fatal("unchecked subject deletion remained available", err)
		}
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.audit ADD CONSTRAINT synthetic_subject_gc_audit CHECK(action<>'retention.purge') NOT VALID`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := p.admin.Exec(context.Background(), `ALTER TABLE public.audit DROP CONSTRAINT IF EXISTS synthetic_subject_gc_audit`)
		if err != nil {
			t.Error(err)
		}
	})
	if _, err := p.a.purgeAuxiliaryBatch(ctx, p.org, "subjects"); err == nil {
		t.Fatal("subject deletion committed without audit")
	}
	var intact bool
	if err := p.admin.QueryRow(ctx, `SELECT count(*)=5 AND NOT EXISTS(SELECT 1 FROM public.identity_subject_gc_cursor WHERE organization_id=$1) FROM public.collaborators WHERE organization_id=$1 AND id=ANY($2::uuid[])`, p.org, subjects).Scan(&intact); err != nil || !intact {
		t.Fatal("audit failure retained partial subject or cursor progress", intact, err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.audit DROP CONSTRAINT synthetic_subject_gc_audit`); err != nil {
		t.Fatal(err)
	}
	if count, err := p.a.purgeAuxiliaryBatch(ctx, p.org, "subjects"); err != nil || count != 1 {
		t.Fatal("subject GC lost its protected references", count, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT count(*)=4 AND bool_and(id<>$3::uuid) FROM public.collaborators WHERE organization_id=$1 AND id=ANY($2::uuid[])`, p.org, subjects, subjects[2]).Scan(&intact); err != nil || !intact {
		t.Fatal("subject history or pending erasure hold was removed", intact, err)
	}
}

func TestIdentityErasureAPISubjectMaintenanceSeeksPastProtectedPrefix(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	initializeFixtureIdentityErasureAPI(t, p)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.collaborators(organization_id,id,subject,display_name,email,alias,last_associated_at)
 SELECT $1,('00000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,'synthetic-gc-held-'||n,'','','Synthetic GC held '||n,clock_timestamp()-interval '1096 days' FROM generate_series(1,5001)n`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.conversation_erasure_jobs
 SELECT organization_id,id,gen_random_uuid(),'awaiting_authority','00000000-0000-0000-0000-000000000000'::uuid,'1970-01-01 UTC'::timestamptz,1,0,0,0,clock_timestamp(),clock_timestamp()
 FROM public.collaborators WHERE organization_id=$1 AND id>='00000000-0000-4000-8000-000000000001' AND id<='00000000-0000-4000-8000-000000005000'`, p.org); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int64{0, 1, 0} {
		if count, err := p.a.purgeAuxiliaryBatch(ctx, p.org, "subjects"); err != nil || count != want {
			t.Fatal("protected prefix starved later subject or exceeded batch", count, want, err)
		}
	}
	var valid bool
	if err := p.admin.QueryRow(ctx, `SELECT count(*)=5000 AND NOT EXISTS(SELECT 1 FROM public.identity_subject_gc_cursor WHERE organization_id=$1 AND cursor_set) FROM public.collaborators WHERE organization_id=$1 AND id>='00000000-0000-4000-8000-000000000001' AND id<='00000000-0000-4000-8000-000000005001'`, p.org).Scan(&valid); err != nil || !valid {
		t.Fatal("GC lost held subjects or its bounded cyclic checkpoint", valid, err)
	}
}
