package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Keep bulk relay cascades outside the namespace AX fence. Each small purge
// commits with its audit while source and both retirement views remain intact.
// No publisher intent is held here: deleting expired relay rows does not change
// source chronology. The DDL lease and privacy pins protect the cascade. The
// caller requests its final intents afterwards and rechecks references again.
func drainConversationGlobalRetirementReferences(ctx context.Context, pool *pgxpool.Pool, organizations []string, day time.Time) (removed int64, pending bool, resultErr error) {
	for _, org := range organizations {
		if removed >= 5000 {
			return removed, true, nil
		}
		err := func() error {
			// The DDL lease precedes every public relation/privacy pin, including
			// during relay cascades against other temporal families.
			tx, err := temporalTx(ctx, pool)
			if err != nil {
				return err
			}
			defer rollbackReadmodelWork(tx)
			if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, org); err != nil {
				return err
			}
			if err = sharedBarrier(ctx, tx, org, true); err != nil {
				return err
			}
			var parent int
			if err = tx.QueryRow(ctx, `SELECT 1 FROM public.readmodel_lock_parents($1)`, org).Scan(&parent); err != nil {
				return err
			}
			var ready bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_conversation_global_epoch e JOIN public.readmodel_conversation_global_retirement r USING(organization_id,generation)
 WHERE e.organization_id=$1 AND e.phase='preparing' AND e.retiring_day=$2 AND r.stream=2 FOR UPDATE OF e,r)
 AND $2::timestamptz+interval '24 hours'<=clock_timestamp()-1095*interval '24 hours'
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow' AND device_scoped AND (dirty_models&2)=2
 AND bucket_start>=$2 AND bucket_start<$2+interval '24 hours')`, org, day).Scan(&ready); err != nil {
				return err
			}
			if !ready {
				pending = true
				return nil
			}
			// This is a deletion batch, not a seek cursor. Date order alone uses
			// the source-time index even when many links share one timestamp.
			tag, err := tx.Exec(ctx, `WITH due AS MATERIALIZED (
 SELECT organization_id,device_id,event_id,event_occurred_at,id,occurred_at FROM public.dlp_event_links
 WHERE organization_id=$1 AND event_occurred_at>=$2 AND event_occurred_at<$3
 ORDER BY event_occurred_at LIMIT $4 FOR UPDATE SKIP LOCKED)
 DELETE FROM public.dlp_event_links d USING due
 WHERE (d.organization_id,d.device_id,d.event_id,d.event_occurred_at,d.id,d.occurred_at)=(due.organization_id,due.device_id,due.event_id,due.event_occurred_at,due.id,due.occurred_at)`, org, day, day.Add(24*time.Hour), 5000-removed)
			if err != nil {
				return err
			}
			count := tag.RowsAffected()
			if count < 0 || count > 5000-removed {
				return errors.New("conversation reference collection exceeded its root bound")
			}
			if count > 0 {
				if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details) VALUES($1,'system','retention.purge','organization',jsonb_build_object('dlp_event_links',$2::bigint))`, org, count); err != nil {
					return err
				}
			}
			var remaining bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.dlp_event_links WHERE organization_id=$1 AND event_occurred_at>=$2 AND event_occurred_at<$3)`, org, day, day.Add(24*time.Hour)).Scan(&remaining); err != nil {
				return err
			}
			if err = tx.Commit(ctx); err != nil {
				return err
			}
			removed += count
			pending = pending || remaining
			return nil
		}()
		if err != nil {
			return removed, pending, err
		}
	}
	return removed, pending, nil
}
