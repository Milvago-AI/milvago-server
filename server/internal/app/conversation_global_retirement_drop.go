package app

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Preparation and collection use separate small commits. This final pass fences
// every tenant and both source roots before the final publication/reference
// proof and atomic source removal. Bulk reference cascades commit beforehand.
func commitConversationGlobalFactDay(ctx context.Context, pool *pgxpool.Pool, day, cutoff time.Time, lease string) (_ bool, resultErr error) {
	day = day.UTC()
	end := day.Add(24 * time.Hour)
	if !readmodelUUIDPattern.MatchString(lease) || !day.Equal(day.Truncate(24*time.Hour)) || end.After(cutoff) {
		return false, errors.New("invalid global conversation physical retirement")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	var expired bool
	if err := pool.QueryRow(ctx, `SELECT $1::timestamptz<=clock_timestamp()-1095*interval '24 hours'`, end).Scan(&expired); err != nil {
		return false, err
	}
	if !expired {
		return false, errors.New("global conversation physical retirement exceeds the admission horizon")
	}
	rows, err := pool.Query(ctx, `SELECT id::text FROM public.organizations ORDER BY id`)
	if err != nil {
		return false, err
	}
	organizations, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return false, err
	}
	removed, pending, err := drainConversationGlobalRetirementReferences(ctx, pool, organizations, day)
	if err != nil || removed > 0 || pending {
		return false, err
	}
	var requested []string
	releaseOnExit := true
	defer func() {
		if releaseOnExit {
			cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			for _, org := range requested {
				if cleanup.Err() != nil {
					resultErr = errors.Join(resultErr, cleanup.Err())
					break
				}
				resultErr = errors.Join(resultErr, releaseConversationGlobalRetirementIntentContext(cleanup, pool, org, lease))
			}
		}
	}()
	for _, org := range organizations {
		request, err := beginReadmodelWork(ctx, pool, org)
		if err != nil {
			return false, err
		}
		var held bool
		err = request.QueryRow(ctx, `SELECT public.request_conversation_global_retirement($1,$2)`, org, lease).Scan(&held)
		if err == nil {
			err = request.Commit(ctx)
		}
		rollbackReadmodelWork(request)
		// A commit error can have an unknown outcome. Best-effort token cleanup
		// is safe even if this request did not become visible.
		if held {
			requested = append(requested, org)
		}
		if err != nil {
			return false, err
		}
		if !held {
			return false, nil
		}
	}
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return false, err
	}
	defer rollbackReadmodelWork(tx)
	// The one queued fence must precede privacy/publisher/source ownership.
	// Its organization pin also stabilizes membership for the final recheck.
	fenced, err := lockConversationGlobalRetirementNamespace(ctx, tx)
	if err != nil || !fenced {
		return false, err
	}
	rows, err = tx.Query(ctx, `SELECT id::text FROM public.organizations ORDER BY id`)
	if err != nil {
		return false, err
	}
	current, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return false, err
	}
	if !slices.Equal(current, organizations) {
		return false, nil
	}
	for _, org := range organizations {
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, org); err != nil {
			return false, err
		}
		private, err := tryConversationGlobalRetirementPrivacy(ctx, tx, org)
		if err != nil || !private {
			return false, err
		}
		var held bool
		if err = tx.QueryRow(ctx, `SELECT 1 FROM public.readmodel_lock_parents($1)`, org).Scan(new(int)); err != nil {
			return false, err
		}
		if err = tx.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,true)`, org).Scan(&held); err != nil {
			return false, err
		}
		if !held {
			return false, nil
		}
		var ready bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.conversation_global_retirement_intent WHERE organization_id=$1 AND lease_token=$2 AND lease_until>clock_timestamp() FOR UPDATE)
 AND EXISTS(SELECT 1 FROM public.readmodel_conversation_global_epoch e JOIN public.readmodel_conversation_global_retirement r USING(organization_id,generation)
 WHERE e.organization_id=$1 AND e.phase='preparing' AND e.retiring_day=$3 AND r.stream=2 FOR UPDATE OF e,r)`, org, lease, day).Scan(&ready); err != nil {
			return false, err
		}
		if !ready {
			return false, nil
		}
	}
	if err = lockConversationGlobalRetirementSource(ctx, tx); err != nil {
		return false, err
	}
	for _, parent := range []string{"shadow_content", "shadow_events"} {
		if err = validateFactStorageParent(ctx, tx, "public", parent); err != nil {
			return false, err
		}
		var attached bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=to_regclass($1) AND inhparent=to_regclass($2))`, "milvago_storage."+parent+"_d"+day.Format("20060102"), "public."+parent).Scan(&attached); err != nil {
			return false, err
		}
		if !attached {
			return false, errors.New("global conversation source partition is not attached")
		}
	}
	for _, org := range organizations {
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, org); err != nil {
			return false, err
		}
		var dirty bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow' AND device_scoped AND (dirty_models&2)=2 AND bucket_start>=$2 AND bucket_start<$3)`, org, day, end).Scan(&dirty); err != nil {
			return false, err
		}
		if dirty {
			return false, nil
		}
		var remaining bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.dlp_event_links WHERE organization_id=$1 AND event_occurred_at>=$2 AND event_occurred_at<$3)`, org, day, end).Scan(&remaining); err != nil {
			return false, err
		}
		if remaining {
			return false, nil
		}
	}
	for _, parent := range []string{"shadow_content", "shadow_events"} {
		qualified := pgx.Identifier{"milvago_storage", parent + "_d" + day.Format("20060102")}.Sanitize()
		if _, err = tx.Exec(ctx, `DELETE FROM milvago_storage.temporal_statistics WHERE table_oid=to_regclass($1)`, qualified); err != nil {
			return false, err
		}
		if _, err = tx.Exec(ctx, `ALTER TABLE `+pgx.Identifier{"public", parent}.Sanitize()+` DETACH PARTITION `+qualified+`; DROP TABLE `+qualified); err != nil {
			return false, err
		}
	}
	for _, org := range organizations {
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, org); err != nil {
			return false, err
		}
		if _, err = tx.Exec(ctx, `SELECT public.commit_conversation_global_retirement($1,$2)`, org, lease); err != nil {
			return false, err
		}
		var released bool
		if err = tx.QueryRow(ctx, `SELECT public.release_conversation_global_retirement($1,$2)`, org, lease).Scan(&released); err != nil {
			return false, err
		}
		if !released {
			return false, errors.New("physical conversation retirement lost its release token")
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	releaseOnExit = false
	return true, nil
}
