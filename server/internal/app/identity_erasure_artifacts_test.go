package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestIdentityErasureAPIArtifactsBoundPrivateRowsAndRollbackPIIWithAudit(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	initializeFixtureIdentityErasureAPI(t, p)
	enqueueFixtureConversationErasure(t, p)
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
		t.Fatal("source erasure did not drain before local artifacts")
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.identity_reveals(organization_id,id,session_hash,actor_id,collaborator_id,privacy_revision,expires_at)
 SELECT $1,gen_random_uuid(),s.token_hash,s.user_id,$2,1,clock_timestamp()+interval '1 hour' FROM public.sessions s CROSS JOIN generate_series(1,5001) n WHERE s.token_hash=$3;
 INSERT INTO public.subject_views(organization_id,actor_id,subject,view,last_at)
 SELECT $1,s.user_id,$2::uuid::text,'synthetic-erasure-view-'||n,clock_timestamp() FROM public.sessions s CROSS JOIN generate_series(1,5001)n WHERE s.token_hash=$3`, pgx.QueryExecModeSimpleProtocol, p.org, p.subject, hash(p.sessions["owner"].Value)); err != nil {
		t.Fatal(err)
	}
	job, claimed, err := claimConversationErasureJob(ctx, p.admin, p.org, p.subject)
	if err != nil || !claimed {
		t.Fatal(claimed, err)
	}
	state := func(reveals, views int, pii bool) {
		t.Helper()
		var r, v int
		var cleared, held bool
		if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.identity_reveals WHERE organization_id=$1 AND collaborator_id=$2),
 (SELECT count(*) FROM public.subject_views WHERE organization_id=$1 AND subject=$2::uuid::text),
 (display_name='' AND email='' AND subject_ciphertext='' AND team=''),
 subject<>'' AND EXISTS(SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2 AND phase='shadow')
 FROM public.collaborators WHERE organization_id=$1 AND id=$2`, p.org, p.subject).Scan(&r, &v, &cleared, &held); err != nil || r != reveals || v != views || cleared != pii || !held {
			t.Fatal("artifact state lost its bound, private data or hold", r, v, cleared, held, err)
		}
	}
	state(5001, 5001, false)
	old := job
	pass, next, err := eraseIdentityDisclosureArtifactsBatch(ctx, p.admin, job, 5000)
	if err != nil || pass.Reveals != 5000 || pass.Views != 0 || pass.PIICleared || pass.Waiting || next.Revision != job.Revision+1 {
		t.Fatal(pass, next, err)
	}
	job = next
	state(1, 5001, false)
	if _, _, err := eraseIdentityDisclosureArtifactsBatch(ctx, p.admin, old, 5000); !errors.Is(err, errConversationErasureLease) {
		t.Fatal("stale artifact lease accepted", err)
	}
	pass, next, err = eraseIdentityDisclosureArtifactsBatch(ctx, p.admin, job, 5000)
	if err != nil || pass.Reveals != 1 || pass.Views != 4999 || pass.PIICleared || pass.Waiting {
		t.Fatal(pass, err)
	}
	job = next
	state(0, 2, false)
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_artifact_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN IF NEW.action='identity.erasure.disclosure.artifacts' THEN RAISE EXCEPTION 'synthetic artifact audit failure'; END IF; RETURN NEW; END $f$;
 CREATE TRIGGER synthetic_artifact_audit_failure BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.synthetic_artifact_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER IF EXISTS synthetic_artifact_audit_failure ON public.audit; DROP FUNCTION IF EXISTS public.synthetic_artifact_audit_failure()`); err != nil {
			t.Error(err)
		}
	})
	if _, next, err := eraseIdentityDisclosureArtifactsBatch(ctx, p.admin, job, 5000); err == nil || !strings.Contains(err.Error(), "synthetic artifact audit failure") || next != job {
		t.Fatal("late artifact audit retained PII or checkpoint changes", next, err)
	}
	state(0, 2, false)
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER synthetic_artifact_audit_failure ON public.audit; DROP FUNCTION public.synthetic_artifact_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	pass, next, err = eraseIdentityDisclosureArtifactsBatch(ctx, p.admin, job, 5000)
	if err != nil || pass.Reveals != 0 || pass.Views != 2 || !pass.PIICleared || pass.Waiting || next.Revision != job.Revision+1 {
		t.Fatal(pass, next, err)
	}
	state(0, 0, true)
	if err = releaseConversationErasureJob(ctx, p.admin, next); err != nil {
		t.Fatal(err)
	}
}

func TestIdentityErasureAPIArtifactsWaitForSourcePublicationAndBusyRows(t *testing.T) {
	p, projector := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	initializeFixtureIdentityErasureAPI(t, p)
	requireHTTP(t, p.as("owner", "POST", "/api/subjects/"+p.subject+"/reveal", map[string]string{"reason": "Synthetic artifact lock verification"}), 200)
	seedConversationErasureSource(t, p, time.Now().UTC().Truncate(24*time.Hour).Add(-3*24*time.Hour+8*time.Hour), 1)
	enqueueFixtureConversationErasure(t, p)
	job, claimed, err := claimConversationErasureJob(ctx, p.admin, p.org, p.subject)
	if err != nil || !claimed {
		t.Fatal(claimed, err)
	}
	if pass, _, err := eraseIdentityDisclosureArtifactsBatch(ctx, p.admin, job, 1); err == nil || pass.PIICleared {
		t.Fatal("artifacts cleared before named source exhaustion", pass, err)
	}
	for _, pool := range []*pgxpool.Pool{p.a.db, projector} {
		if pass, _, err := eraseIdentityDisclosureArtifactsBatch(ctx, pool, job, 1); err == nil || pass.PIICleared {
			t.Fatal("restricted principal acquired artifact worker authority", pass, err)
		}
	}
	work := beginConversationRawStateWork(t, p)
	defer rollbackReadmodelWork(work)
	if _, err = work.Exec(ctx, `DELETE FROM public.shadow_events WHERE organization_id=$1 AND collaborator_id=$2`, p.org, p.subject); err != nil {
		t.Fatal(err)
	}
	if err = work.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var queued int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow' AND device_scoped AND dirty_models<>0`, p.org).Scan(&queued); err != nil || queued < 1 {
		t.Fatal("fixture did not commit an actual model invalidation", queued, err)
	}
	if pass, next, err := eraseIdentityDisclosureArtifactsBatch(ctx, p.admin, job, 1); err != nil || !pass.Waiting || pass.PIICleared || next != job {
		t.Fatal("unpublished erasure invalidations were skipped", pass, next, err)
	}
	for range 8 {
		pass, err := processConversationGlobalBatch(ctx, projector, p.org, 64, 0)
		if err != nil || pass.Deferred != 0 {
			t.Fatal(pass, err)
		}
		if pass.Claimed == 0 {
			break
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
	if err = holder.QueryRow(ctx, `SELECT id::text FROM public.identity_reveals WHERE organization_id=$1 AND collaborator_id=$2 FOR UPDATE`, p.org, p.subject).Scan(&held); err != nil || held == "" {
		t.Fatal(err)
	}
	if pass, next, err := eraseIdentityDisclosureArtifactsBatch(ctx, p.admin, job, 5000); err != nil || !pass.Waiting || pass.PIICleared || next != job {
		t.Fatal("busy artifact did not defer atomically", pass, next, err)
	}
	rollbackReadmodelWork(holder)
	pass, next, err := eraseIdentityDisclosureArtifactsBatch(ctx, p.admin, job, 5000)
	if err != nil || pass.Waiting || !pass.PIICleared || pass.Reveals != 1 {
		t.Fatal("artifact retry failed after row release", pass, next, err)
	}
	if err = releaseConversationErasureJob(ctx, p.admin, next); err != nil {
		t.Fatal(err)
	}
	for _, maximum := range []int{-1, 0, 5001} {
		if _, _, err := eraseIdentityDisclosureArtifactsBatch(ctx, nil, job, maximum); err == nil {
			t.Fatal("invalid artifact bound reached database", maximum)
		}
	}
}
