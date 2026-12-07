package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// After source exhaustion, a prior deletion may still have committed its queue
// invalidation without publishing the replacement view. Subject attribution is
// absent from those queue keys, so conservatively repair one tenant device/day.
func selectIdentityErasureRepairDay(ctx context.Context, pool *pgxpool.Pool, job conversationErasureJob) (device string, day time.Time, present bool, resultErr error) {
	if !validConversationErasureJob(job) {
		return "", day, false, errConversationErasureLease
	}
	fence, err := ensureIdentityErasureRepairFence(ctx, pool, job)
	if err != nil {
		return "", day, false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := beginReadmodelWork(ctx, pool, job.Organization)
	if err != nil {
		return "", day, false, err
	}
	defer rollbackReadmodelWork(tx)
	var current bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2 AND job_id=$3 AND lease_id=$4 AND revision=$5 AND phase='shadow' AND lease_until>clock_timestamp())`, job.Organization, job.Subject, job.ID, job.Lease, job.Revision).Scan(&current); err != nil {
		return "", day, false, err
	}
	if !current {
		return "", day, false, errConversationErasureLease
	}
	err = tx.QueryRow(ctx, `SELECT device_id::text,bucket_start FROM public.readmodel_work
 WHERE organization_id=$1 AND family='shadow' AND device_scoped AND dirty_models<>0 AND queued_at<=$2
 ORDER BY queued_at,device_id,bucket_start LIMIT 1`, job.Organization, fence).Scan(&device, &day)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", time.Time{}, false, nil
	}
	if err != nil {
		return "", time.Time{}, false, err
	}
	return device, day.UTC().Truncate(24 * time.Hour), true, nil
}
