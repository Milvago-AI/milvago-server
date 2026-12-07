package app

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Commit model-only expiry before source cleanup can acquire queue markers.
// Holding private key rows while updating facts would invert publisher order.
func (a *App) purgeReadmodelIdentityKeyBatch(ctx context.Context, org string) (int64, error) {
	tx, err := tenantTx(ctx, a.db, org)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return 0, err
	}
	if err = sharedBarrier(ctx, tx, org, true); err != nil {
		return 0, err
	}
	var installed, snapshots bool
	if err = tx.QueryRow(ctx, `SELECT to_regclass('public.readmodel_presence_account_hours') IS NOT NULL,to_regclass('public.readmodel_presence_snapshots') IS NOT NULL`).Scan(&installed, &snapshots); err != nil {
		return 0, err
	}
	if !installed {
		return 0, nil
	}
	privacy, err := a.readPrivacy(ctx, tx, org)
	if err != nil {
		return 0, err
	}
	var count int64
	if err = tx.QueryRow(ctx, `SELECT public.purge_readmodel_account_keys($1,$2,5000)`, org, privacy.Config.IdentityDays).Scan(&count); err != nil {
		return 0, err
	}
	var cleared int
	if snapshots {
		if err = tx.QueryRow(ctx, `SELECT public.purge_presence_snapshot($1)`, org).Scan(&cleared); err != nil {
			return 0, err
		}
	}
	if count > 0 || cleared > 0 {
		if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details) VALUES($1,'system','retention.purge','organization',jsonb_build_object('readmodel_identity_keys',$2::bigint,'readmodel_snapshots',$3::integer))`, org, count, cleared); err != nil {
			return 0, err
		}
	}
	return count, tx.Commit(ctx)
}

func eraseSubjectFactsWithReadmodels(ctx context.Context, tx pgx.Tx, org, subject string) (int64, error) {
	// Large erasures use the durable worker. The legacy synchronous path must
	// never remove an identity while leaving its newly attributed reports behind.
	var observations int64
	if err := tx.QueryRow(ctx, `SELECT public.erase_discovery_subject_observations($1,$2,5000)`, org, subject).Scan(&observations); err != nil {
		return 0, err
	}
	if observations == 5000 {
		var more bool
		if err := tx.QueryRow(ctx, `SELECT public.discovery_subject_observations_pending($1,$2)`, org, subject).Scan(&more); err != nil {
			return 0, err
		}
		if more {
			return 0, apiError{503, "identity_binding_not_ready", "This erasure requires background processing. Retry when identity maintenance is available."}
		}
	}
	if observations > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details)
 VALUES($1,'system','identity.erasure.discovery',$2,jsonb_build_object('observations',$3::bigint))`, org, subject, observations); err != nil {
			return 0, err
		}
	}
	var count int64
	var installed bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.readmodel_presence_account_hours') IS NOT NULL`).Scan(&installed); err != nil {
		return 0, err
	}
	if !installed {
		err := tx.QueryRow(ctx, `WITH erased AS (
 DELETE FROM public.shadow_events WHERE organization_id=$1 AND collaborator_id=$2
 RETURNING organization_id,device_id,id,occurred_at
 ), markers AS (
 INSERT INTO public.shadow_erased_events(organization_id,device_id,event_id,expires_at)
 SELECT organization_id,device_id,id,occurred_at+interval '1096 days' FROM erased ON CONFLICT DO NOTHING RETURNING event_id
 ) SELECT count(*) FROM erased`, org, subject).Scan(&count)
		return count, err
	}
	err := tx.QueryRow(ctx, `SELECT public.erase_subject_facts_with_readmodels($1,$2)`, org, subject).Scan(&count)
	return count, err
}
