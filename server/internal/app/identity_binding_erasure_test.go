package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestIdentityBindingErasureBatchKeepsOpaqueHistoryAndOtherPersonsBinding(t *testing.T) {
	p, x, event := newIdentityBindingIngestFixture(t)
	ctx := context.Background()
	first := recordFixtureIdentityBinding(t, p, p.subject)
	recordFixtureIdentityBinding(t, p, p.subject)
	tx := identityBindingRuntimeTx(t, p)
	other, err := p.a.associateIdentity(ctx, tx, p.org, "synthetic-erasure-other-subject", "other-binding@example.invalid", "Synthetic other account")
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	second := recordFixtureIdentityBinding(t, p, other)
	enqueueFixtureConversationErasure(t, p)
	job, claimed, err := claimConversationErasureJob(ctx, p.admin, p.org, p.subject)
	if err != nil || !claimed {
		t.Fatal(claimed, err)
	}
	for n := 0; n < 2; n++ {
		pass, next, err := eraseIdentityBindingJobBatch(ctx, p.admin, job, 1)
		if err != nil || pass.Windows != 1 || pass.Detached || pass.Exhausted || pass.Waiting || next.Revision != job.Revision+1 {
			t.Fatal("bounded history erasure changed a different person's binding or lost its checkpoint", pass, next, err)
		}
		job = next
	}
	pass, next, err := eraseIdentityBindingJobBatch(ctx, p.admin, job, 1)
	if err != nil || !pass.Exhausted || pass.Windows != 0 || pass.Detached || pass.Waiting {
		t.Fatal("binding erasure did not prove its indexed exhaustion", pass, err)
	}
	job = next
	var preserved bool
	if err = p.admin.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(erased AND NOT subject_present AND subject_id='00000000-0000-0000-0000-000000000000')
 AND EXISTS(SELECT 1 FROM public.device_collaborators WHERE organization_id=$1 AND device_id=$2 AND collaborator_id=$3)
 FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2 AND bound_at<$4`, p.org, p.device, other, second).Scan(&preserved); err != nil || !preserved {
		t.Fatal("erasure lost interval receipts or detached the next person", preserved, err)
	}
	// Deleting this disposable fixture's pending row simulates the later authority
	// phase only: the interval itself must still reject an unseen old delivery.
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject); err != nil {
		t.Fatal(err)
	}
	event.OccurredAt = first
	assertBindingIngestAck(t, x, event)
	if err = p.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3)`, p.org, p.device, event.ID).Scan(&preserved); err != nil || !preserved {
		t.Fatal("completed hold removal readmitted an unseen erased event", preserved, err)
	}
	event.ID = "a8320000-0000-4000-8000-000000000002"
	event.OccurredAt = second
	assertBindingIngestAck(t, x, event)
	if err = p.admin.QueryRow(ctx, `SELECT collaborator_id=$4 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, event.ID, other).Scan(&preserved); err != nil || !preserved {
		t.Fatal("opaque first-person interval suppressed the next person's event", preserved, err)
	}
}

func TestIdentityBindingErasureBatchDetachmentAndStaleLeaseAreAtomic(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	first := recordFixtureIdentityBinding(t, p, p.subject)
	enqueueFixtureConversationErasure(t, p)
	job, claimed, err := claimConversationErasureJob(ctx, p.admin, p.org, p.subject)
	if err != nil || !claimed {
		t.Fatal(claimed, err)
	}
	stale := job
	stale.Revision++
	pass, next, err := eraseIdentityBindingJobBatch(ctx, p.admin, stale, 1)
	if !errors.Is(err, errConversationErasureLease) || pass != (identityBindingErasurePass{}) || next != stale {
		t.Fatal("stale binding worker reported committed progress", pass, next, err)
	}
	var unchanged bool
	if err = p.admin.QueryRow(ctx, `SELECT NOT erased AND subject_present AND subject_id=$3 AND until_at=$4::timestamptz+interval '8 hours'
 AND EXISTS(SELECT 1 FROM public.device_collaborators WHERE organization_id=$1 AND device_id=$2 AND collaborator_id=$3)
 AND NOT EXISTS(SELECT 1 FROM public.audit WHERE organization_id=$1 AND action='identity.erasure.bindings')
 FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2 AND bound_at=$4`, p.org, p.device, p.subject, first).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("stale lease committed detachment, history change or audit", unchanged, err)
	}
	// The fixture owner pool intentionally has one connection. Hold contention
	// on a separate connection so the worker reaches the database's NOWAIT lock.
	busyConn, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer busyConn.Close(ctx)
	busy, err := busyConn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(busy)
	if _, err = busy.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	var held string
	if err = busy.QueryRow(ctx, `SELECT id::text FROM public.devices WHERE organization_id=$1 AND id=$2 FOR UPDATE`, p.org, p.device).Scan(&held); err != nil || held != p.device {
		t.Fatal(err)
	}
	pass, next, err = eraseIdentityBindingJobBatch(ctx, p.admin, job, 1)
	if err != nil || !pass.Waiting || pass.Windows != 0 || pass.Detached || next != job {
		t.Fatal("busy device was mutated or retained partial progress", pass, next, err)
	}
	if err = busy.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_binding_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN IF NEW.action='identity.erasure.bindings' THEN RAISE EXCEPTION 'synthetic binding audit failure'; END IF; RETURN NEW; END $f$;
 CREATE TRIGGER synthetic_binding_audit_failure BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.synthetic_binding_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER IF EXISTS synthetic_binding_audit_failure ON public.audit; DROP FUNCTION IF EXISTS public.synthetic_binding_audit_failure()`); err != nil {
			t.Error(err)
		}
	})
	pass, next, err = eraseIdentityBindingJobBatch(ctx, p.admin, job, 1)
	if err == nil || pass != (identityBindingErasurePass{}) || next != job {
		t.Fatal("late audit failure was reported as committed binding progress", pass, next, err)
	}
	if _, err = p.admin.Exec(ctx, `DROP TRIGGER synthetic_binding_audit_failure ON public.audit; DROP FUNCTION public.synthetic_binding_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT subject_present AND NOT erased
 AND EXISTS(SELECT 1 FROM public.device_collaborators WHERE organization_id=$1 AND device_id=$2 AND collaborator_id=$3)
 AND EXISTS(SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$3 AND revision=$4)
 FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2 AND bound_at=$5`, p.org, p.device, p.subject, job.Revision, first).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("late audit failure retained detachment, interval or checkpoint changes", unchanged, err)
	}
	pass, next, err = eraseIdentityBindingJobBatch(ctx, p.admin, job, 1)
	if err != nil || pass.Windows != 1 || !pass.Detached || pass.Waiting || next.Revision != job.Revision+1 {
		t.Fatal("current lease did not commit history and detachment together", pass, next, err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT erased AND NOT subject_present AND until_at<clock_timestamp()
 AND NOT EXISTS(SELECT 1 FROM public.device_collaborators WHERE organization_id=$1 AND device_id=$2)
 AND (SELECT count(*)=1 FROM public.audit WHERE organization_id=$1 AND action='identity.erasure.bindings')
 FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2 AND bound_at=$3`, p.org, p.device, first).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("current lease retained live identity or duplicated audit", unchanged, err)
	}
	assertIdentityBindingResolution(t, p, first.Add(time.Microsecond), "", true, false)
	if _, _, err = eraseIdentityBindingJobBatch(ctx, p.admin, job, 1); !errors.Is(err, errConversationErasureLease) {
		t.Fatal("already used lease revision was accepted", err)
	}
}

func TestIdentityBindingErasureBatchRejectsMalformedInputsBeforeDatabase(t *testing.T) {
	job := conversationErasureJob{Organization: "a8320000-0000-4000-8000-000000000001", Subject: "a8320000-0000-4000-8000-000000000002", ID: "a8320000-0000-4000-8000-000000000003", Lease: "a8320000-0000-4000-8000-000000000004", Revision: 1, Phase: "shadow"}
	for _, maximum := range []int{-1, 0, 5001} {
		if _, _, err := eraseIdentityBindingJobBatch(context.Background(), nil, job, maximum); err == nil {
			t.Fatal("invalid batch bound reached the database", maximum)
		}
	}
	job.Subject = "image/png;base64,AA=="
	if _, _, err := eraseIdentityBindingJobBatch(context.Background(), nil, job, 1); err == nil {
		t.Fatal("invalid erasure scope reached the database")
	}
}

func TestIdentityBindingErasureControllerFencesHistoryBeforeDrainingFacts(t *testing.T) {
	p, x, event := newIdentityBindingIngestFixture(t)
	ctx := context.Background()
	event.OccurredAt = recordFixtureIdentityBinding(t, p, p.subject)
	assertBindingIngestAck(t, x, event)
	var baseline int64
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND collaborator_id=$2`, p.org, p.subject).Scan(&baseline); err != nil || baseline < 1 {
		t.Fatal(baseline, err)
	}
	enqueueFixtureConversationErasure(t, p)
	pass, err := processConversationErasureJobBatch(ctx, p.admin, p.org, p.subject, 1)
	if err != nil || pass.Facts != 0 || pass.SourceExhausted || pass.Waiting {
		t.Fatal("controller drained source before its durable bounded binding fence", pass, err)
	}
	var fenced bool
	if err = p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*)=$3 FROM public.shadow_events WHERE organization_id=$1 AND collaborator_id=$2)
 AND NOT EXISTS(SELECT 1 FROM public.identity_binding_windows WHERE organization_id=$1 AND subject_id=$2 AND subject_present)
 AND NOT EXISTS(SELECT 1 FROM public.device_collaborators WHERE organization_id=$1 AND collaborator_id=$2)
 AND EXISTS(SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2 AND phase='shadow' AND fact_count=0 AND pass_count=1 AND lease_until<=clock_timestamp())`, p.org, p.subject, baseline).Scan(&fenced); err != nil || !fenced {
		t.Fatal("controller lost its pre-source history checkpoint or retained its lease", fenced, err)
	}
	var removed int64
	for n := int64(0); n <= baseline; n++ {
		pass, err = processConversationErasureJobBatch(ctx, p.admin, p.org, p.subject, 1)
		if err != nil || pass.Waiting || pass.Facts > 1 {
			t.Fatal("controller lost bounded source progress after binding fence", pass, err)
		}
		removed += pass.Facts
		if pass.SourceExhausted && pass.Facts == 0 {
			break
		}
	}
	if removed != baseline {
		t.Fatal("controller omitted a source fact after fencing history", removed, baseline)
	}
	if err = p.admin.QueryRow(ctx, `SELECT phase='shadow' AND fact_count=$3 AND lease_until<=clock_timestamp()
 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject, baseline).Scan(&fenced); err != nil || !fenced {
		t.Fatal("controller asserted full erasure from source-only exhaustion", fenced, err)
	}
}

func TestIdentityBindingErasureControllerRepairsSourceEmptyInvalidationsBeforeExhaustion(t *testing.T) {
	p, _, _ := newIdentityBindingIngestFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	seedConversationErasureSource(t, p, day.Add(8*time.Hour), 1)
	tx := beginConversationRawStateWork(t, p)
	if _, err := tx.Exec(ctx, `DELETE FROM public.shadow_events WHERE organization_id=$1 AND collaborator_id=$2`, p.org, p.subject); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	enqueueFixtureConversationErasure(t, p)
	var before int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow' AND device_scoped AND (dirty_models&2)=2`, p.org).Scan(&before); err != nil || before < 1 {
		t.Fatal("fixture did not preserve committed invalidations after source deletion", before, err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_erasure_repair_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN IF NEW.action='privacy.erase.batch' THEN RAISE EXCEPTION 'synthetic repair audit failure'; END IF; RETURN NEW; END $f$;
 CREATE TRIGGER synthetic_erasure_repair_audit_failure BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.synthetic_erasure_repair_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := p.admin.Exec(context.Background(), `DROP TRIGGER IF EXISTS synthetic_erasure_repair_audit_failure ON public.audit; DROP FUNCTION IF EXISTS public.synthetic_erasure_repair_audit_failure()`)
		if err != nil {
			t.Error(err)
		}
	})
	if pass, err := processConversationErasureJobBatch(ctx, p.admin, p.org, p.subject, 1); err == nil || !strings.Contains(err.Error(), "synthetic repair audit failure") || pass.SourceExhausted {
		t.Fatal("source-empty controller skipped repair or committed without audit", pass, err)
	}
	var unchanged bool
	if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*)=$2 FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow' AND device_scoped AND (dirty_models&2)=2)
 AND EXISTS(SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$3 AND pass_count=1 AND fact_count=0 AND lease_until<=clock_timestamp())`, p.org, before, p.subject).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("failed repair retained queue or job progress", unchanged, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER synthetic_erasure_repair_audit_failure ON public.audit; DROP FUNCTION public.synthetic_erasure_repair_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	exhausted := false
	maximumPasses := before + 2
	for n := 0; n < maximumPasses; n++ {
		pass, err := processConversationErasureJobBatch(ctx, p.admin, p.org, p.subject, 1)
		if err != nil || pass.Waiting || pass.Facts != 0 || pass.References != 0 {
			t.Fatal("source-empty repair lost bounded progress", pass, err)
		}
		var pending int
		if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow' AND device_scoped AND (dirty_models&2)=2`, p.org).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		if pass.SourceExhausted {
			if pending != 0 {
				t.Fatal("controller declared exhaustion with unpublished invalidations", pending)
			}
			exhausted = true
			break
		}
		if pending >= before {
			t.Fatal("repair did not remove an actual invalidation", before, pending)
		}
		before = pending
	}
	if !exhausted {
		t.Fatal("source-empty controller did not converge")
	}
	tx = beginConversationRawStateWork(t, p)
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	rollbackReadmodelWork(tx)
	var pending bool
	if err := p.admin.QueryRow(ctx, `SELECT phase='shadow' AND fact_count=0 AND pass_count>0 AND lease_until<=clock_timestamp() FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&pending); err != nil || !pending {
		t.Fatal("repair claimed full erasure or lost its durable checkpoint", pending, err)
	}
}
