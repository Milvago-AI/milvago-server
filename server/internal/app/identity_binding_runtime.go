package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func identityBindingProtocolAvailable(ctx context.Context, tx pgx.Tx) (bool, error) {
	var table, record, close, resolve, guard bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.identity_binding_windows') IS NOT NULL,
 to_regprocedure('public.record_identity_binding(uuid,uuid,uuid,integer)') IS NOT NULL,
 to_regprocedure('public.close_identity_binding(uuid,uuid)') IS NOT NULL,
 to_regprocedure('public.resolve_identity_binding(uuid,uuid,timestamptz)') IS NOT NULL,
 to_regprocedure('public.require_identity_binding_context(uuid)') IS NOT NULL`).Scan(&table, &record, &close, &resolve, &guard); err != nil {
		return false, err
	}
	if !table && !record && !close && !resolve && !guard {
		return false, nil
	}
	if !table || !record || !close || !resolve || !guard {
		return false, apiError{503, "identity_binding_not_ready", "Identity association is temporarily unavailable. Retry shortly."}
	}
	return true, nil
}

func identityBindingProtocolError(err error) error {
	var failure *pgconn.PgError
	if errors.As(err, &failure) && failure.Code == "54000" && failure.ConstraintName == "milvago_identity_floor_scope" {
		return apiError{400, "identity_retention_scope_too_large", "This privacy policy affects too many organizations. Apply it to smaller groups."}
	}
	if errors.As(err, &failure) && failure.Code == "55000" {
		switch failure.ConstraintName {
		case "milvago_identity_binding_not_ready":
			return apiError{503, "identity_binding_not_ready", "Identity association is temporarily unavailable. Retry shortly."}
		case "milvago_identity_erasure_pending":
			return apiError{409, "identity_erasure_pending", "Identity erasure is still in progress."}
		}
	}
	return err
}

func setVerifiedIdentityBinding(ctx context.Context, tx pgx.Tx, org, device, subject string, identityDays int) error {
	if !readmodelUUIDPattern.MatchString(org) || !readmodelUUIDPattern.MatchString(device) || !readmodelUUIDPattern.MatchString(subject) || identityDays < 7 || identityDays > maxDataRetentionDays {
		return errors.New("invalid verified identity binding scope")
	}
	ready, err := identityBindingProtocolAvailable(ctx, tx)
	if err != nil {
		return err
	}
	if ready {
		_, err = tx.Exec(ctx, `SELECT public.record_identity_binding($1,$2,$3,$4)`, org, device, subject, identityDays)
		return identityBindingProtocolError(err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO public.device_collaborators(organization_id,device_id,collaborator_id,bound_at,expires_at)
 VALUES($1,$2,$3,$4::timestamptz,$4::timestamptz+interval '8 hours') ON CONFLICT(organization_id,device_id)
 DO UPDATE SET collaborator_id=excluded.collaborator_id,bound_at=excluded.bound_at,expires_at=excluded.expires_at`, org, device, subject, time.Now().UTC())
	return err
}

func closeVerifiedIdentityBinding(ctx context.Context, tx pgx.Tx, org, device string) (bool, error) {
	if !readmodelUUIDPattern.MatchString(org) || !readmodelUUIDPattern.MatchString(device) {
		return false, errors.New("invalid verified identity binding scope")
	}
	ready, err := identityBindingProtocolAvailable(ctx, tx)
	if err != nil {
		return false, err
	}
	if ready {
		var removed bool
		err = tx.QueryRow(ctx, `SELECT public.close_identity_binding($1,$2)`, org, device).Scan(&removed)
		return removed, identityBindingProtocolError(err)
	}
	tag, err := tx.Exec(ctx, `DELETE FROM public.device_collaborators WHERE organization_id=$1 AND device_id=$2`, org, device)
	return err == nil && tag.RowsAffected() > 0, err
}
