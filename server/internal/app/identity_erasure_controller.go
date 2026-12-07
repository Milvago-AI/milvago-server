package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type identityErasureLocalPass struct {
	Source     conversationErasurePass
	Disclosure identityDisclosureArtifactPass
	Phase      string
	Waiting    bool
}

func validIdentityErasureLocalLease(job conversationErasureJob) bool {
	if job.Phase != "shadow" && job.Phase != "other_artifacts" {
		return false
	}
	job.Phase = "shadow"
	return validConversationErasureJob(job)
}

// Source primitives continue to accept shadow leases only. This release can
// also end the lease whose atomic publication advanced to the next local phase.
func releaseIdentityErasureLocalLease(ctx context.Context, pool *pgxpool.Pool, job conversationErasureJob) error {
	if !validIdentityErasureLocalLease(job) {
		return errConversationErasureLease
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := beginReadmodelWork(ctx, pool, job.Organization)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	tag, err := tx.Exec(ctx, `UPDATE public.conversation_erasure_jobs SET lease_until='1970-01-01 UTC',revision=revision+1,updated_at=clock_timestamp()
 WHERE organization_id=$1 AND subject_id=$2 AND job_id=$3 AND lease_id=$4 AND revision=$5 AND phase=$6`, job.Organization, job.Subject, job.ID, job.Lease, job.Revision, job.Phase)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errConversationErasureLease
	}
	return tx.Commit(ctx)
}

// Advancing to other_artifacts proves only these source/model/disclosure stages.
// Historical/export artifacts and the independent recovery authority still keep
// the subject pending; this controller never removes its hold or says complete.
func processIdentityErasureLocalBatch(ctx context.Context, pool *pgxpool.Pool, org, subject string, maximum int) (pass identityErasureLocalPass, resultErr error) {
	pass.Phase = "shadow"
	source, err := processConversationErasureJobBatch(ctx, pool, org, subject, maximum)
	pass.Source, pass.Waiting = source, source.Waiting
	if err != nil {
		return pass, err
	}
	if source.Waiting || !source.SourceExhausted || source.Facts != 0 || source.References != 0 {
		return pass, nil
	}
	job, claimed, err := claimConversationErasureJob(ctx, pool, org, subject)
	if err != nil {
		return pass, err
	}
	if !claimed {
		pass.Waiting = true
		return pass, nil
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := releaseIdentityErasureLocalLease(cleanup, pool, job); err != nil && !errors.Is(err, errConversationErasureLease) {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	// A source pass reports exhaustion of its selected day. Recheck the actual
	// remaining calendar before starting any later phase under the new lease.
	_, present, err := selectConversationErasureJobDay(ctx, pool, job)
	if err != nil {
		return pass, err
	}
	if present {
		pass.Source.SourceExhausted = false
		return pass, nil
	}
	disclosure, next, err := eraseIdentityDisclosureArtifactsBatchMode(ctx, pool, job, maximum, true)
	if err != nil {
		return pass, err
	}
	job = next
	pass.Disclosure, pass.Phase, pass.Waiting = disclosure, next.Phase, disclosure.Waiting
	return pass, nil
}
