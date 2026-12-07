package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Fold one device's bounded roots OR collect at most 5000 expired hourly roots.
// Only the final empty-state transition needs the exclusive organization scope.
func collectConversationGlobalRetirementBatch(ctx context.Context, pool *pgxpool.Pool, org, lease string, foldLimit int) (conversationRetirementCollection, error) {
	if !readmodelUUIDPattern.MatchString(org) || !readmodelUUIDPattern.MatchString(lease) || foldLimit < 1 || foldLimit > 5000 {
		return conversationRetirementCollection{}, errors.New("invalid conversation collection scope")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	for attempt := 0; attempt < 2; attempt++ {
		pass, finalize, err := collectConversationGlobalRetirementShared(ctx, pool, org, lease, foldLimit)
		if conversationRetirementLockBusy(err) {
			return conversationRetirementCollection{Waiting: true}, nil
		}
		if err != nil || !finalize {
			return pass, err
		}
		pass, err = finishConversationGlobalRetirementCollection(ctx, pool, org, lease, foldLimit)
		if err != nil || !pass.Waiting || attempt == 1 {
			return pass, err
		}
	}
	return conversationRetirementCollection{Waiting: true}, nil
}

func collectConversationGlobalRetirementShared(ctx context.Context, pool *pgxpool.Pool, org, lease string, foldLimit int) (pass conversationRetirementCollection, finalize bool, resultErr error) {
	tx, err := beginReadmodelWork(ctx, pool, org)
	if err != nil {
		return pass, false, err
	}
	defer rollbackReadmodelWork(tx)
	var held bool
	if err = tx.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, org).Scan(&held); err != nil {
		return pass, false, err
	}
	if !held {
		pass.Waiting = true
		var ownIntent bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.conversation_global_retirement_intent WHERE organization_id=$1 AND lease_token=$2 AND lease_until>clock_timestamp())`, org, lease).Scan(&ownIntent)
		return pass, ownIntent, err
	}
	var generation int64
	var phase string
	var day *time.Time
	if err = tx.QueryRow(ctx, `SELECT generation,phase,retiring_day FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1`, org).Scan(&generation, &phase, &day); err != nil {
		return pass, false, err
	}
	if phase == "idle" {
		return pass, true, nil
	}
	if phase != "committed" || day == nil {
		pass.Waiting = true
		return pass, false, nil
	}
	if err = tx.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement_stage($1,$2)`, org, lease).Scan(&held); err != nil {
		return pass, false, err
	}
	if !held {
		pass.Waiting = true
		return pass, false, nil
	}
	var physical bool
	if err = tx.QueryRow(ctx, `SELECT to_regclass($3) IS NULL AND to_regclass($4) IS NULL
 AND EXISTS(SELECT 1 FROM public.readmodel_conversation_global_retirement WHERE organization_id=$1 AND generation=$2 AND stream=2)`, org, generation,
		"milvago_storage.shadow_events_d"+day.UTC().Format("20060102"), "milvago_storage.shadow_content_d"+day.UTC().Format("20060102")).Scan(&physical); err != nil {
		return pass, false, err
	}
	if !physical {
		return pass, false, errors.New("conversation collection lacks a completed physical retirement")
	}
	var device string
	err = tx.QueryRow(ctx, `SELECT device_id::text FROM (
 (SELECT device_id FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND staged_generation=$2 ORDER BY device_id,source,tool,provider,initial_key LIMIT 1)
 UNION ALL
 (SELECT device_id FROM public.readmodel_conversation_global WHERE organization_id=$1 AND staged_generation=$2 ORDER BY device_id,source,tool,provider,initial_key LIMIT 1)
 ) candidates ORDER BY device_id LIMIT 1`, org, generation).Scan(&device)
	if err == nil {
		if err = tx.QueryRow(ctx, `SELECT public.fold_conversation_global_stages($1,$2,$3,$4)`, org, lease, min(foldLimit, 64), device).Scan(&pass.Folded); err != nil {
			return pass, false, err
		}
		return pass, false, tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return pass, false, err
	}
	var residual bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND staged_generation IS NOT NULL)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_global WHERE organization_id=$1 AND staged_generation IS NOT NULL)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_global_stage WHERE organization_id=$1)`, org).Scan(&residual); err != nil {
		return pass, false, err
	}
	if residual {
		return pass, false, errors.New("conversation collection found unowned residual stages")
	}
	ready, err := retireReadmodelRangeMode(ctx, tx, org, "shadow_events", *day, day.Add(24*time.Hour), true, lease, false)
	if err != nil {
		return pass, false, err
	}
	return pass, ready, tx.Commit(ctx)
}
