package app

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The immutable fence excludes genuinely new work while retaining coalesced
// invalidations. Capture it only after checking source exhaustion under EX.
func ensureIdentityErasureRepairFence(ctx context.Context, pool *pgxpool.Pool, job conversationErasureJob) (time.Time, error) {
	if !validConversationErasureJob(job) {
		return time.Time{}, errConversationErasureLease
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	fast, err := beginReadmodelWork(ctx, pool, job.Organization)
	if err != nil {
		return time.Time{}, err
	}
	defer rollbackReadmodelWork(fast)
	var current bool
	var existing *time.Time
	err = fast.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.conversation_erasure_jobs
 WHERE organization_id=$1 AND subject_id=$2 AND job_id=$3 AND lease_id=$4 AND revision=$5 AND phase='shadow' AND lease_until>clock_timestamp()),
 (SELECT repair_before FROM public.identity_erasure_repair_fences WHERE organization_id=$1 AND subject_id=$2 AND job_id=$3)`, job.Organization, job.Subject, job.ID, job.Lease, job.Revision).Scan(&current, &existing)
	rollbackReadmodelWork(fast)
	if err != nil {
		return time.Time{}, err
	}
	if !current {
		return time.Time{}, errConversationErasureLease
	}
	if existing != nil {
		return *existing, nil
	}
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return time.Time{}, err
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, strings.ToLower(job.Organization)); err != nil {
		return time.Time{}, err
	}
	chain, err := barrierChain(ctx, tx, job.Organization)
	if err != nil {
		return time.Time{}, err
	}
	if len(chain) == 0 || !strings.EqualFold(chain[len(chain)-1], job.Organization) {
		return time.Time{}, errors.New("identity repair organization unavailable")
	}
	for i, id := range chain {
		query := `SELECT pg_advisory_xact_lock_shared(` + barrierKeySQL + `)`
		if i == len(chain)-1 {
			query = `SELECT pg_advisory_xact_lock(` + barrierKeySQL + `)`
		}
		if _, err = tx.Exec(ctx, query, id); err != nil {
			return time.Time{}, err
		}
	}
	if _, err = tx.Exec(ctx, `SELECT public.require_identity_binding_context($1)`, job.Organization); err != nil {
		return time.Time{}, err
	}
	if _, err = tx.Exec(ctx, `SELECT 1 FROM public.readmodel_lock_parents($1)`, job.Organization); err != nil {
		return time.Time{}, err
	}
	if err = pinConversationGlobalProjectorSourceScope(ctx, tx, job.Organization); err != nil {
		return time.Time{}, err
	}
	var held int
	err = tx.QueryRow(ctx, `SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2
 AND job_id=$3 AND lease_id=$4 AND revision=$5 AND phase='shadow' AND lease_until>clock_timestamp() FOR UPDATE`, job.Organization, job.Subject, job.ID, job.Lease, job.Revision).Scan(&held)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, errConversationErasureLease
	}
	if err != nil {
		return time.Time{}, err
	}
	err = tx.QueryRow(ctx, `SELECT repair_before FROM public.identity_erasure_repair_fences WHERE organization_id=$1 AND subject_id=$2 AND job_id=$3`, job.Organization, job.Subject, job.ID).Scan(&existing)
	if err == nil {
		if existing == nil {
			return time.Time{}, errors.New("identity repair fence is incomplete")
		}
		return *existing, tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, err
	}
	var named bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.identity_binding_windows WHERE organization_id=$1 AND subject_id=$2 AND subject_present AND NOT erased)`, job.Organization, job.Subject).Scan(&named); err != nil {
		return time.Time{}, err
	}
	if named {
		return time.Time{}, errors.New("identity repair fence requires binding exhaustion")
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE NOWAIT; SET LOCAL plan_cache_mode=force_custom_plan`); err != nil {
		return time.Time{}, err
	}
	var from, until, at time.Time
	if err = tx.QueryRow(ctx, `SELECT covered_from,covered_to FROM public.conversation_global_source_bounds($1)`, job.Organization).Scan(&from, &until); err != nil {
		return time.Time{}, err
	}
	err = tx.QueryRow(ctx, conversationErasureDaySQL, job.Organization, job.Subject, from, until).Scan(&at)
	if err == nil {
		return time.Time{}, errors.New("identity repair fence requires source exhaustion")
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, err
	}
	var fence time.Time
	err = tx.QueryRow(ctx, `INSERT INTO public.identity_erasure_repair_fences(organization_id,subject_id,job_id,repair_before)
 VALUES($1,$2,$3,clock_timestamp()) ON CONFLICT(organization_id,subject_id) DO NOTHING RETURNING repair_before`, job.Organization, job.Subject, job.ID).Scan(&fence)
	if err != nil {
		return time.Time{}, err
	}
	var audit string
	if err = tx.QueryRow(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details)
 VALUES($1,'system','privacy.erase.repair.fence',$2,jsonb_build_object('repair_before',$3::timestamptz)) RETURNING id`, job.Organization, job.ID, fence).Scan(&audit); err != nil {
		return time.Time{}, err
	}
	if err = enqueuePrivacyAudit(ctx, tx, job.Organization, audit); err != nil {
		return time.Time{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return time.Time{}, err
	}
	return fence, nil
}
