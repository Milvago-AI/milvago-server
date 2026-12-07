package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func initializeFixtureIdentityBindingBootstrap(t *testing.T, p *projectionFixture) {
	t.Helper()
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for range 2 {
		if err = initializeIdentityBindingBootstrap(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER identity_binding_bootstrap_fence ON public.shadow_events;
 DROP TRIGGER identity_binding_bootstrap_fence ON public.device_collaborators;
 DROP TRIGGER seed_identity_binding_bootstrap ON public.organizations;
 DROP FUNCTION public.fence_identity_binding_bootstrap(),public.seed_identity_binding_bootstrap(); DROP TABLE public.identity_binding_bootstrap`); err != nil {
			t.Error(err)
		}
	})
}

func TestIdentityBindingBootstrapAdoptsEightThousandRealPointersWithFrozenPolicyAndIngressFence(t *testing.T) {
	p, x, event := newIdentityBindingIngestFixture(t)
	ctx := context.Background()
	initializeFixtureIdentityErasureAPI(t, p)
	initializeFixtureIdentityReadFloors(t, p)
	var from, until time.Time
	if err := p.admin.QueryRow(ctx, `SELECT clock_timestamp()-interval '1 hour',clock_timestamp()+interval '7 hours'`).Scan(&from, &until); err != nil {
		t.Fatal(err)
	}
	// Use one shared captured boundary rather than two advancing clocks.
	until = from.Add(8 * time.Hour)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1,md5('synthetic-binding-bootstrap-device-'||n)::uuid,decode(md5('synthetic-bootstrap-key-'||n)||md5('synthetic-bootstrap-key2-'||n),'hex'),'Synthetic bootstrap device','test','test','approved' FROM generate_series(1,7999)n`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `WITH keys AS (SELECT md5('synthetic-binding-bootstrap-device-'||n)::uuid device FROM generate_series(1,7999)n UNION ALL SELECT $2::uuid)
 INSERT INTO public.device_collaborators(organization_id,device_id,collaborator_id,bound_at,expires_at)
 SELECT $1,k.device,$3,$4,$5 FROM keys k`, p.org, p.device, p.subject, from, until); err != nil {
		t.Fatal(err)
	}
	initializeFixtureIdentityBindingBootstrap(t, p)
	event.OccurredAt = from.Add(5 * time.Minute)
	// The retained pointer predates this fixture's text-collection consent.
	// Metadata-only delivery isolates migration fencing from that content gate.
	event.Prompt = nil
	assertFenced := func() {
		t.Helper()
		response := x.call(t, []V2Event{event}, 503)
		if !strings.Contains(response.Body.String(), "identity_binding_not_ready") {
			t.Fatal("ingress failed outside the bootstrap fence")
		}
		var stored bool
		if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND occurred_at=$4)`, p.org, p.device, event.ID, event.OccurredAt).Scan(&stored); err != nil || stored {
			t.Fatal("unready ingress committed its source fact", stored, err)
		}
	}
	assertFenced()
	var inserted int
	for n := range 16 {
		pass, err := bootstrapIdentityBindingBatch(ctx, p.admin, p.org, 500)
		if err != nil || pass.Waiting || pass.Complete || pass.Examined != 500 || pass.Inserted != 500 || pass.Erased != 0 || pass.Detached != 0 {
			t.Fatal("bootstrap lost its bounded pointer progress", n, pass, err)
		}
		inserted += pass.Inserted
		if n == 0 {
			putFixtureIdentityFloorPolicy(t, p, 365)
		}
		assertFenced()
	}
	if inserted != 8000 {
		t.Fatal("physical legacy pointer count was not eight thousand", inserted)
	}
	pass, err := bootstrapIdentityBindingBatch(ctx, p.admin, p.org, 500)
	if err != nil || pass.Waiting || !pass.Complete || pass.Examined != 0 {
		t.Fatal("bootstrap failed its final empty seek", pass, err)
	}
	var exact bool
	if err = p.admin.QueryRow(ctx, `SELECT count(*)=8000 AND bool_and(bound_at=$2 AND until_at=$3 AND identity_until=$3::timestamptz+interval '90 days' AND expires_at=$3::timestamptz+interval '1096 days' AND subject_present AND NOT erased AND subject_id=$4::uuid)
 FROM public.identity_binding_windows WHERE organization_id=$1`, p.org, from, until, p.subject).Scan(&exact); err != nil || !exact {
		t.Fatal("migration renewed a grant or changed its frozen policy", exact, err)
	}
	assertBindingIngestAck(t, x, event)
	if err = p.admin.QueryRow(ctx, `SELECT collaborator_id=$4 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, event.ID, p.subject).Scan(&exact); err != nil || !exact {
		t.Fatal("adopted interval did not resolve actual delayed ingestion", exact, err)
	}
	if again, err := bootstrapIdentityBindingBatch(ctx, p.admin, p.org, 500); err != nil || !again.Complete || again.Examined != 0 || again.Inserted != 0 {
		t.Fatal("retry reset a completed bootstrap", again, err)
	}
	recordFixtureIdentityBinding(t, p, p.subject)
}

func TestIdentityBindingBootstrapPreservesOpaqueHistoryAndErasesPendingLegacyPointer(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	initializeFixtureIdentityErasureAPI(t, p)
	initializeFixtureIdentityReadFloors(t, p)
	putFixtureIdentityFloorPolicy(t, p, 7)
	putFixtureIdentityFloorPolicy(t, p, 90)
	const expired = "c9100000-0000-4000-8000-000000000001"
	const opaque = "c9100000-0000-4000-8000-000000000002"
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1,d::uuid,decode(md5(d)||md5('synthetic-bootstrap-'||d),'hex'),'Synthetic bootstrap device','test','test','approved' FROM unnest($2::text[])d`, p.org, []string{expired, opaque}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.device_collaborators(organization_id,device_id,collaborator_id,bound_at,expires_at)
 VALUES($1,$2,$3,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '6 hours'),
 ($1,$4,$3,clock_timestamp()-interval '10 days',clock_timestamp()-interval '10 days'+interval '1 hour'),
 ($1,$5,$3,clock_timestamp()-interval '20 days',clock_timestamp()-interval '20 days'+interval '1 hour')`, p.org, p.device, p.subject, expired, opaque); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.identity_binding_windows(organization_id,device_id,bound_at,until_at,binding_period,subject_id,subject_present,erased,identity_until,expires_at)
 SELECT organization_id,device_id,bound_at,expires_at,tstzrange(bound_at,expires_at,'[)'),$3::uuid,false,false,expires_at+interval '7 days',expires_at+interval '1096 days'
 FROM public.device_collaborators WHERE organization_id=$1 AND device_id=$2`, p.org, opaque, "00000000-0000-0000-0000-000000000000"); err != nil {
		t.Fatal(err)
	}
	enqueueFixtureConversationErasure(t, p)
	initializeFixtureIdentityBindingBootstrap(t, p)
	pass, err := bootstrapIdentityBindingBatch(ctx, p.admin, p.org, 500)
	if err != nil || pass.Waiting || pass.Examined != 3 || pass.Inserted != 2 || pass.Erased != 2 || pass.Detached != 2 {
		t.Fatal("pending legacy pointer was not atomically made opaque", pass, err)
	}
	var preserved bool
	if err = p.admin.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2 AND NOT subject_present AND NOT erased AND identity_until=until_at+interval '7 days')
 AND NOT EXISTS(SELECT 1 FROM public.identity_binding_windows WHERE organization_id=$1 AND subject_present)
 AND (SELECT count(*)=2 FROM public.identity_binding_windows WHERE organization_id=$1 AND erased AND subject_id=$3::uuid AND until_at<=clock_timestamp())
 AND (SELECT count(*)=1 FROM public.device_collaborators WHERE organization_id=$1)`, p.org, opaque, "00000000-0000-0000-0000-000000000000").Scan(&preserved); err != nil || !preserved {
		t.Fatal("bootstrap restored opaque identity or lost an erased interval", preserved, err)
	}
}

func TestIdentityBindingBootstrapBusyRowsAuditFailureAndRestrictedPrincipalsCannotAdvanceCursor(t *testing.T) {
	p, projector := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	initializeFixtureIdentityErasureAPI(t, p)
	initializeFixtureIdentityReadFloors(t, p)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.device_collaborators VALUES($1,$2,$3,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '6 hours')`, p.org, p.device, p.subject); err != nil {
		t.Fatal(err)
	}
	initializeFixtureIdentityBindingBootstrap(t, p)
	for _, pool := range []*pgxpool.Pool{p.a.db, projector} {
		if pass, err := bootstrapIdentityBindingBatch(ctx, pool, p.org, 500); err == nil || pass.Complete || pass.Inserted != 0 {
			t.Fatal("restricted principal advanced owner bootstrap", pass, err)
		}
	}
	connection, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(ctx)
	holder, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	var held string
	if err = holder.QueryRow(ctx, `SELECT id::text FROM public.devices WHERE organization_id=$1 AND id=$2 FOR UPDATE`, p.org, p.device).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if pass, err := bootstrapIdentityBindingBatch(ctx, p.admin, p.org, 500); err != nil || !pass.Waiting || pass.Inserted != 0 {
		t.Fatal("busy device advanced the migration cursor", pass, err)
	}
	rollbackReadmodelWork(holder)
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_binding_bootstrap_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN IF NEW.action='identity.binding.bootstrap' THEN RAISE EXCEPTION 'synthetic bootstrap audit failure'; END IF; RETURN NEW; END $f$;
 CREATE TRIGGER synthetic_binding_bootstrap_audit_failure BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.synthetic_binding_bootstrap_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER IF EXISTS synthetic_binding_bootstrap_audit_failure ON public.audit; DROP FUNCTION IF EXISTS public.synthetic_binding_bootstrap_audit_failure()`); err != nil {
			t.Error(err)
		}
	})
	if pass, err := bootstrapIdentityBindingBatch(ctx, p.admin, p.org, 500); err == nil || !strings.Contains(err.Error(), "synthetic bootstrap audit failure") || pass.Inserted != 0 {
		t.Fatal("late audit did not roll back bootstrap", pass, err)
	}
	var clean bool
	if err = p.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.identity_binding_bootstrap WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.identity_binding_windows WHERE organization_id=$1)`, p.org).Scan(&clean); err != nil || !clean {
		t.Fatal("failed bootstrap retained cursor or history", clean, err)
	}
	if _, err = p.a.db.Exec(ctx, `SELECT complete FROM public.identity_binding_bootstrap`); err == nil {
		t.Fatal("runtime read private migration progress")
	}
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "42501" {
		t.Fatal("private bootstrap ACL failed unexpectedly", err)
	}
	for _, maximum := range []int{-1, 0, 501} {
		if _, err := bootstrapIdentityBindingBatch(ctx, nil, p.org, maximum); err == nil {
			t.Fatal("invalid bootstrap bound reached database", maximum)
		}
	}
}

func TestIdentityBindingBootstrapRejectsUnknownAuthorityAndSeedsNewEmptyOrganization(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	initializeFixtureIdentityErasureAPI(t, p)
	initializeFixtureIdentityReadFloors(t, p)
	initializeFixtureIdentityBindingBootstrap(t, p)
	owner, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	var before, after, created string
	if err = owner.QueryRow(ctx, `SELECT coalesce(current_setting('milvago.organization_id',true),'')`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err = owner.QueryRow(ctx, `INSERT INTO public.organizations(name,parent_id) VALUES('Synthetic bootstrap organization',$1) RETURNING id::text`, p.org).Scan(&created); err != nil {
		t.Fatal(err)
	}
	if err = owner.QueryRow(ctx, `SELECT coalesce(current_setting('milvago.organization_id',true),'')`).Scan(&after); err != nil || after != before {
		t.Fatal("new organization seed leaked its tenant context", before, after, err)
	}
	if _, err = owner.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, created); err != nil {
		t.Fatal(err)
	}
	var ready bool
	if err = owner.QueryRow(ctx, `SELECT complete AND NOT cursor_set FROM public.identity_binding_bootstrap WHERE organization_id=$1`, created).Scan(&ready); err != nil || !ready {
		t.Fatal("new empty organization inherited an unfinished legacy migration", ready, err)
	}
	if _, err = owner.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, before); err != nil {
		t.Fatal(err)
	}
	if _, err = owner.Exec(ctx, `GRANT SELECT ON public.identity_binding_bootstrap TO milvago_lookup`); err != nil {
		t.Fatal(err)
	}
	if err = initializeIdentityBindingBootstrap(ctx, owner, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("bootstrap accepted unknown progress-table authority")
	}
	rollbackReadmodelWork(owner)
	owner, err = p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	if _, err = owner.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.fence_identity_binding_bootstrap() TO milvago_lookup`); err != nil {
		t.Fatal(err)
	}
	if err = initializeIdentityBindingBootstrap(ctx, owner, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("bootstrap accepted unknown write-fence authority")
	}
}

func TestIdentityBindingBootstrapRejectsMalformedOverlapAndKeepsExpiredFloorAnonymous(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	initializeFixtureIdentityErasureAPI(t, p)
	initializeFixtureIdentityReadFloors(t, p)
	putFixtureIdentityFloorPolicy(t, p, 7)
	putFixtureIdentityFloorPolicy(t, p, 90)
	const expired = "c9100000-0000-4000-8000-000000000003"
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status) VALUES($1,$2,decode(md5('synthetic-malformed-bootstrap')||md5('synthetic-malformed-bootstrap2'),'hex'),'Synthetic bootstrap device','test','test','approved')`, p.org, expired); err != nil {
		t.Fatal(err)
	}
	var from, old time.Time
	if err := p.admin.QueryRow(ctx, `SELECT clock_timestamp()-interval '1 hour',clock_timestamp()-interval '10 days'`).Scan(&from, &old); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.device_collaborators(organization_id,device_id,collaborator_id,bound_at,expires_at) VALUES($1,$2,$3,$4,$4::timestamptz+interval '11 hours'),($1,$5,$3,$6,$6::timestamptz+interval '1 hour')`, p.org, p.device, p.subject, from, expired, old); err != nil {
		t.Fatal(err)
	}
	initializeFixtureIdentityBindingBootstrap(t, p)
	if pass, err := bootstrapIdentityBindingBatch(ctx, p.admin, p.org, 500); err == nil || pass.Complete || pass.Inserted != 0 {
		t.Fatal("malformed old grant was silently renewed or dropped", pass, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.device_collaborators SET expires_at=bound_at+interval '7 hours' WHERE organization_id=$1 AND device_id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, insertIdentityBindingWindowSQL, p.org, p.device, p.subject, from.Add(-time.Hour), from.Add(5*time.Hour)); err != nil {
		t.Fatal(err)
	}
	pass, err := bootstrapIdentityBindingBatch(ctx, p.admin, p.org, 500)
	var overlap *pgconn.PgError
	if !errors.As(err, &overlap) || overlap.Code != "23P01" || pass.Inserted != 0 || pass.Complete {
		t.Fatal("legacy bootstrap bypassed the actual temporal exclusion", pass, err)
	}
	var intact bool
	if err := p.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.identity_binding_bootstrap WHERE organization_id=$1) AND (SELECT count(*)=1 FROM public.identity_binding_windows WHERE organization_id=$1)`, p.org).Scan(&intact); err != nil || !intact {
		t.Fatal("conflicting batch retained a partial cursor or window", intact, err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2 AND bound_at=$3`, p.org, p.device, from.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	pass, err = bootstrapIdentityBindingBatch(ctx, p.admin, p.org, 500)
	if err != nil || pass.Inserted != 2 || pass.Examined != 2 || pass.Complete {
		t.Fatal("fixed migration did not resume exact bounded windows", pass, err)
	}
	pass, err = bootstrapIdentityBindingBatch(ctx, p.admin, p.org, 500)
	if err != nil || !pass.Complete {
		t.Fatal(pass, err)
	}
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	var subject *string
	var erased, allowed bool
	if err = tx.QueryRow(ctx, `SELECT collaborator::text,erased,identity_allowed FROM public.resolve_identity_binding($1,$2,$3)`, p.org, expired, old.Add(30*time.Minute)).Scan(&subject, &erased, &allowed); err != nil || subject != nil || erased || allowed {
		t.Fatal("bootstrap restored an identity expired under a durable floor", subject, erased, allowed, err)
	}
}
