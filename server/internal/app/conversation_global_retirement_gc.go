package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type conversationRetirementCollection struct {
	Folded            int
	Complete, Waiting bool
}

// Finalization owns the exclusive epoch scope, with a zero bulk-root budget.
// Shared collection must drain both representations and old hours beforehand.
func finishConversationGlobalRetirementCollection(ctx context.Context, pool *pgxpool.Pool, org, lease string, foldLimit int) (_ conversationRetirementCollection, resultErr error) {
	var pass conversationRetirementCollection
	if !readmodelUUIDPattern.MatchString(org) || !readmodelUUIDPattern.MatchString(lease) || foldLimit < 1 || foldLimit > 5000 {
		return pass, errors.New("invalid conversation collection scope")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	request, err := beginReadmodelWork(ctx, pool, org)
	if err != nil {
		return pass, err
	}
	defer rollbackReadmodelWork(request)
	var held bool
	if err = request.QueryRow(ctx, `SELECT public.request_conversation_global_retirement($1,$2)`, org, lease).Scan(&held); err != nil {
		return pass, err
	}
	if err = request.Commit(ctx); err != nil {
		return pass, err
	}
	if !held {
		pass.Waiting = true
		return pass, nil
	}
	releaseOnExit := true
	defer func() {
		if releaseOnExit {
			resultErr = errors.Join(resultErr, releaseConversationGlobalRetirementIntent(pool, org, lease))
		}
	}()
	tx, err := beginReadmodelWork(ctx, pool, org)
	if err != nil {
		return pass, err
	}
	defer rollbackReadmodelWork(tx)
	if err = tx.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement($1)`, org).Scan(&held); err != nil {
		return pass, err
	}
	if !held {
		releaseOnExit = false
		pass.Waiting = true
		return pass, nil
	}
	var active bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.conversation_global_retirement_intent WHERE organization_id=$1 AND lease_token=$2 AND lease_until>clock_timestamp() FOR UPDATE)`, org, lease).Scan(&active); err != nil {
		return pass, err
	}
	if !active {
		return pass, errors.New("conversation collection lost its active lease")
	}
	var generation int64
	var phase string
	var day *time.Time
	if err = tx.QueryRow(ctx, `SELECT generation,phase,retiring_day FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1 FOR UPDATE`, org).Scan(&generation, &phase, &day); err != nil {
		return pass, err
	}
	finish := func() (conversationRetirementCollection, error) {
		if err := tx.QueryRow(ctx, `SELECT public.release_conversation_global_retirement($1,$2)`, org, lease).Scan(&held); err != nil {
			return pass, err
		}
		if !held {
			return pass, errors.New("conversation collection lost its lease")
		}
		err := tx.Commit(ctx)
		if err == nil {
			releaseOnExit = false
		}
		return pass, err
	}
	if phase == "idle" {
		var residual bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_conversation_global_retirement WHERE organization_id=$1)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND staged_generation IS NOT NULL)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_global WHERE organization_id=$1 AND staged_generation IS NOT NULL)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_global_stage WHERE organization_id=$1)`, org).Scan(&residual); err != nil {
			return pass, err
		}
		if residual || day != nil {
			return pass, errors.New("idle conversation collection has residual retirement state")
		}
		pass.Complete = true
		return finish()
	}
	if phase != "committed" || day == nil {
		pass.Waiting = true
		return finish()
	}
	// Never fold a staged view until the physical DROP and its complete
	// enumeration checkpoint have committed together.
	var physical bool
	if err = tx.QueryRow(ctx, `SELECT to_regclass($3) IS NULL AND to_regclass($4) IS NULL
 AND EXISTS(SELECT 1 FROM public.readmodel_conversation_global_retirement WHERE organization_id=$1 AND generation=$2 AND stream=2)`, org, generation,
		"milvago_storage.shadow_events_d"+day.UTC().Format("20060102"), "milvago_storage.shadow_content_d"+day.UTC().Format("20060102")).Scan(&physical); err != nil {
		return pass, err
	}
	if !physical {
		return pass, errors.New("conversation collection lacks a completed physical retirement")
	}
	var residual bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND staged_generation IS NOT NULL)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_global WHERE organization_id=$1 AND staged_generation IS NOT NULL)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_global_stage WHERE organization_id=$1)`, org).Scan(&residual); err != nil {
		return pass, err
	}
	if residual {
		pass.Waiting = true
		return finish()
	}
	ready, err := retireReadmodelRangeMode(ctx, tx, org, "shadow_events", *day, day.Add(24*time.Hour), true, "", true)
	if err != nil {
		return pass, err
	}
	if !ready {
		return finish()
	}
	// Backfill checkpoint deletion and idle commit together, so an interleaved
	// enumerator cannot recreate an obsolete checkpoint before this transition.
	if _, err = tx.Exec(ctx, `DELETE FROM public.readmodel_conversation_global_retirement WHERE organization_id=$1 AND generation=$2`, org, generation); err != nil {
		return pass, err
	}
	tag, err := tx.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='idle',retiring_day=NULL,updated_at=clock_timestamp()
 WHERE organization_id=$1 AND generation=$2 AND phase='committed'`, org, generation)
	if err != nil {
		return pass, err
	}
	if tag.RowsAffected() != 1 {
		return pass, errors.New("conversation collection lost its committed epoch")
	}
	pass.Complete = true
	return finish()
}
