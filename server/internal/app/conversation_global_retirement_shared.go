package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func stageConversationGlobalRetirementBatch(ctx context.Context, pool *pgxpool.Pool, org, lease string, day time.Time, maximum int) (conversationRetirementPass, error) {
	day = day.UTC()
	if !readmodelUUIDPattern.MatchString(org) || !readmodelUUIDPattern.MatchString(lease) || maximum < 1 || maximum > 64 || !day.Equal(day.Truncate(24*time.Hour)) {
		return conversationRetirementPass{}, errors.New("invalid conversation retirement scope")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	for attempt := 0; attempt < 2; attempt++ {
		pass, initialize, err := stageConversationGlobalRetirementShared(ctx, pool, org, lease, day, maximum)
		if conversationRetirementLockBusy(err) {
			return conversationRetirementPass{Waiting: true}, nil
		}
		if err != nil || !initialize {
			return pass, err
		}
		if attempt == 1 {
			return conversationRetirementPass{Waiting: true}, nil
		}
		pass, err = prepareConversationGlobalRetirementEpoch(ctx, pool, org, lease, day, maximum)
		if err != nil || pass.Waiting {
			return pass, err
		}
	}
	return conversationRetirementPass{Waiting: true}, nil
}

// Shared organization ownership stabilizes the epoch without stopping live
// publishers. The separate transaction-scoped staging token serializes only
// preparers; a failed TRY or cursor NOWAIT rolls back without an intent lease.
func stageConversationGlobalRetirementShared(ctx context.Context, pool *pgxpool.Pool, org, lease string, day time.Time, maximum int) (pass conversationRetirementPass, initialize bool, resultErr error) {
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
		// A previous bounded exclusive attempt deliberately retained its finite
		// gate. Its owner must retry that attempt instead of waiting behind itself.
		var ownIntent bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.conversation_global_retirement_intent WHERE organization_id=$1 AND lease_token=$2 AND lease_until>clock_timestamp())`, org, lease).Scan(&ownIntent)
		return pass, ownIntent, err
	}
	var phase string
	var retired *time.Time
	err = tx.QueryRow(ctx, `SELECT phase,retiring_day FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1`, org).Scan(&phase, &retired)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return pass, false, err
	}
	if phase == "" || phase == "idle" {
		return pass, true, nil
	}
	if phase == "committed" {
		pass.Waiting = true
		return pass, false, nil
	}
	if phase != "preparing" || retired == nil || !retired.Equal(day) {
		return pass, false, errors.New("another conversation retirement day is in progress")
	}
	if err = tx.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement_stage($1,$2)`, org, lease).Scan(&held); err != nil {
		return pass, false, err
	}
	if !held {
		pass.Waiting = true
		return pass, false, nil
	}
	if err = tx.QueryRow(ctx, `SELECT examined,applied,prepared FROM public.advance_conversation_global_retirement($1,$2,$3)`, org, lease, maximum).Scan(&pass.Examined, &pass.Applied, &pass.Prepared); err != nil {
		return pass, false, err
	}
	return pass, false, tx.Commit(ctx)
}
