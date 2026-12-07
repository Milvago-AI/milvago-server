package app

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type identityDisclosureArtifactPass struct {
	Reveals, Views      int64
	PIICleared, Waiting bool
}

// This owner-only primitive clears only local disclosure artifacts. The digest
// and pending job remain the reassociation hold until independent recovery and
// current identity-provider authority have acknowledged the complete erasure.
func eraseIdentityDisclosureArtifactsBatch(ctx context.Context, pool *pgxpool.Pool, job conversationErasureJob, maximum int) (pass identityDisclosureArtifactPass, next conversationErasureJob, resultErr error) {
	return eraseIdentityDisclosureArtifactsBatchMode(ctx, pool, job, maximum, false)
}

func eraseIdentityDisclosureArtifactsBatchMode(ctx context.Context, pool *pgxpool.Pool, job conversationErasureJob, maximum int, advance bool) (pass identityDisclosureArtifactPass, next conversationErasureJob, resultErr error) {
	next = job
	if !validConversationErasureJob(job) || maximum < 1 || maximum > 5000 {
		return pass, next, errors.New("invalid identity artifact erasure batch")
	}
	fence, err := ensureIdentityErasureRepairFence(ctx, pool, job)
	if err != nil {
		return pass, next, err
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	defer func() {
		if resultErr != nil {
			pass, next = identityDisclosureArtifactPass{}, job
			if conversationRetirementLockBusy(resultErr) {
				pass, resultErr = identityDisclosureArtifactPass{Waiting: true}, nil
			}
		}
	}()
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return pass, next, err
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, strings.ToLower(job.Organization)); err != nil {
		return pass, next, err
	}
	chain, err := barrierChain(ctx, tx, job.Organization)
	if err != nil {
		return pass, next, err
	}
	if len(chain) == 0 || !strings.EqualFold(chain[len(chain)-1], job.Organization) {
		return pass, next, errors.New("identity artifact organization unavailable")
	}
	for i, id := range chain {
		query := `SELECT pg_advisory_xact_lock_shared(` + barrierKeySQL + `)`
		if i == len(chain)-1 {
			query = `SELECT pg_advisory_xact_lock(` + barrierKeySQL + `)`
		}
		if _, err = tx.Exec(ctx, query, id); err != nil {
			return pass, next, err
		}
	}
	if err = requireIdentityErasureAPI(ctx, tx); err != nil {
		return pass, next, err
	}
	for _, query := range []string{`SELECT public.require_identity_binding_context($1)`, `SELECT 1 FROM public.readmodel_lock_parents($1)`} {
		if _, err = tx.Exec(ctx, query, job.Organization); err != nil {
			return pass, next, err
		}
	}
	if err = pinConversationGlobalProjectorSourceScope(ctx, tx, job.Organization); err != nil {
		return pass, next, err
	}
	var current bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2 AND job_id=$3 AND lease_id=$4 AND revision=$5 AND phase='shadow' AND lease_until>clock_timestamp())`, job.Organization, job.Subject, job.ID, job.Lease, job.Revision).Scan(&current); err != nil {
		return pass, next, err
	}
	if !current {
		return pass, next, errConversationErasureLease
	}
	if pending, e := historicalErasureArtifactsPending(ctx, tx, job.Organization); e != nil {
		return pass, next, e
	} else if pending {
		return identityDisclosureArtifactPass{Waiting: true}, job, nil
	}
	var blocked bool
	if err = tx.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM public.identity_binding_windows WHERE organization_id=$1 AND subject_id=$2 AND subject_present AND NOT erased)
 OR EXISTS(SELECT 1 FROM public.discovery_observations WHERE organization_id=$1 AND subject_id=$2)
 OR EXISTS(SELECT 1 FROM public.device_collaborators WHERE organization_id=$1 AND collaborator_id=$2)
 OR EXISTS(SELECT 1 FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow' AND device_scoped AND dirty_models<>0 AND queued_at<=$3)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1 AND phase<>'idle')
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_global_stage WHERE organization_id=$1)`, job.Organization, job.Subject, fence).Scan(&blocked); err != nil {
		return pass, next, err
	}
	if blocked {
		return identityDisclosureArtifactPass{Waiting: true}, job, nil
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE NOWAIT; SET LOCAL plan_cache_mode=force_custom_plan`); err != nil {
		return pass, next, err
	}
	var from, until, at time.Time
	if err = tx.QueryRow(ctx, `SELECT covered_from,covered_to FROM public.conversation_global_source_bounds($1)`, job.Organization).Scan(&from, &until); err != nil {
		return pass, next, err
	}
	err = tx.QueryRow(ctx, conversationErasureDaySQL, job.Organization, job.Subject, from, until).Scan(&at)
	if err == nil {
		return identityDisclosureArtifactPass{Waiting: true}, job, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return pass, next, err
	}
	tag, err := tx.Exec(ctx, `WITH due AS MATERIALIZED (
 SELECT id FROM public.identity_reveals WHERE organization_id=$1 AND collaborator_id=$2 LIMIT $3 FOR UPDATE NOWAIT)
 DELETE FROM public.identity_reveals r USING due WHERE r.organization_id=$1 AND r.id=due.id`, job.Organization, job.Subject, maximum)
	if err != nil {
		return pass, next, err
	}
	pass.Reveals = tag.RowsAffected()
	tag, err = tx.Exec(ctx, `WITH due AS MATERIALIZED (
 SELECT actor_id,view FROM public.subject_views WHERE organization_id=$1 AND subject=$2 LIMIT $3 FOR UPDATE NOWAIT)
 DELETE FROM public.subject_views v USING due WHERE v.organization_id=$1 AND v.subject=$2 AND v.actor_id=due.actor_id AND v.view=due.view`, job.Organization, job.Subject, maximum-int(pass.Reveals))
	if err != nil {
		return pass, next, err
	}
	pass.Views = tag.RowsAffected()
	if pass.Reveals < 0 || pass.Views < 0 || pass.Reveals+pass.Views > int64(maximum) {
		return pass, next, errors.New("identity artifact erasure exceeded its batch bound")
	}
	var pending bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.identity_reveals WHERE organization_id=$1 AND collaborator_id=$2)
 OR EXISTS(SELECT 1 FROM public.subject_views WHERE organization_id=$1 AND subject=$3)`, job.Organization, job.Subject, job.Subject).Scan(&pending); err != nil {
		return pass, next, err
	}
	if !pending {
		tag, err = tx.Exec(ctx, `UPDATE public.collaborators SET display_name='',email='',subject_ciphertext='',team=''
 WHERE organization_id=$1 AND id=$2`, job.Organization, job.Subject)
		if err != nil {
			return pass, next, err
		}
		if tag.RowsAffected() != 1 {
			return pass, next, errors.New("identity artifact erasure lost its subject hold")
		}
		pass.PIICleared = true
	}
	if advance && pass.PIICleared {
		next.Phase = "other_artifacts"
	}
	var audit string
	if err = tx.QueryRow(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details)
 VALUES($1,'system','identity.erasure.disclosure.artifacts',$2,jsonb_build_object('reveals',$3::bigint,'views',$4::bigint,'pii_cleared',$5::boolean,'phase_after',$6::text)) RETURNING id`, job.Organization, job.ID, pass.Reveals, pass.Views, pass.PIICleared, next.Phase).Scan(&audit); err != nil {
		return pass, next, err
	}
	if err = enqueuePrivacyAudit(ctx, tx, job.Organization, audit); err != nil {
		return pass, next, err
	}
	if err = tx.QueryRow(ctx, `UPDATE public.conversation_erasure_jobs SET reference_count=reference_count+$6,pass_count=pass_count+1,
 revision=revision+1,lease_until=clock_timestamp()+interval '30 seconds',updated_at=clock_timestamp(),phase=$7
 WHERE organization_id=$1 AND subject_id=$2 AND job_id=$3 AND lease_id=$4 AND revision=$5 AND phase='shadow' AND lease_until>clock_timestamp()
 RETURNING revision`, job.Organization, job.Subject, job.ID, job.Lease, job.Revision, pass.Reveals+pass.Views, next.Phase).Scan(&next.Revision); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			err = errConversationErasureLease
		}
		return pass, next, err
	}
	if err = tx.Commit(ctx); err != nil {
		return pass, next, err
	}
	return pass, next, nil
}
