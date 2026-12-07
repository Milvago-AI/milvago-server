package app

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Recheck each pass: a worker started before an online upgrade must adopt the
// new publisher after commit. A partial installation must never fall back and
// acknowledge global invalidations with a legacy-only publication.
func runtimeConversationGlobalProtocol(ctx context.Context, pool *pgxpool.Pool) (bool, error) {
	var installed, ready bool
	err := pool.QueryRow(ctx, `WITH entries AS (
 SELECT to_regprocedure(signature) AS id FROM unnest(ARRAY[
 'public.publish_conversation_global_hours(uuid,uuid[],timestamptz[])',
 'public.conversation_global_source_floor(uuid)',
 'public.conversation_global_source_bounds(uuid)',
 'public.certify_conversation_global_coverage(uuid)']) signature)
 SELECT to_regclass('public.readmodel_conversation_global') IS NOT NULL OR EXISTS(SELECT 1 FROM entries WHERE id IS NOT NULL),
 (SELECT count(*)=4 AND bool_and(id IS NOT NULL AND has_function_privilege(current_user,id,'EXECUTE')) FROM entries)`).
		Scan(&installed, &ready)
	if err != nil {
		return false, err
	}
	if installed && !ready {
		return false, errors.New("global conversation worker protocol is incomplete")
	}
	return installed, nil
}

func processRuntimeReadmodelBatch(ctx context.Context, pool *pgxpool.Pool, org string) (readmodelBatchPass, error) {
	global, err := runtimeConversationGlobalProtocol(ctx, pool)
	if err != nil {
		return readmodelBatchPass{}, err
	}
	if global {
		return processConversationGlobalBatch(ctx, pool, org, 64, 100)
	}
	return processReadmodelBatchCoalesced(ctx, pool, org, 64, 100, rebuildShadowBuckets)
}

func processRuntimeConversationBackfill(ctx context.Context, pool *pgxpool.Pool, org string) (bool, error) {
	global, err := runtimeConversationGlobalProtocol(ctx, pool)
	if err != nil {
		return false, err
	}
	if global {
		day, err := nextConversationGlobalBackfillDay(ctx, pool, org)
		if errors.Is(err, pgx.ErrNoRows) {
			if _, err = certifyConversationGlobalCoverage(ctx, pool, org); err != nil {
				return false, err
			}
			// A new installation can have fewer physical days than the presence
			// window. Certify its absent days through the existing source probe;
			// otherwise the closed-day history base can never become eligible.
			day, err = nextPresenceBackfillDay(ctx, pool, org)
			if errors.Is(err, pgx.ErrNoRows) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			pass, err := presenceBackfillBatch(ctx, pool, org, day, 500)
			return pass.Queued > 0, err
		}
		if err != nil {
			return false, err
		}
		pass, err := conversationGlobalBackfillBatch(ctx, pool, org, day, 64)
		return pass.Queued > 0, err
	}
	day, err := nextConversationBackfillDay(ctx, pool, org)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, certifyConversationCoverage(ctx, pool, org)
	}
	if err != nil {
		return false, err
	}
	pass, err := conversationBackfillBatch(ctx, pool, org, day, 500)
	return pass.Queued > 0, err
}
