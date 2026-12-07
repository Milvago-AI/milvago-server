package app

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

func identityReadFloorAvailable(ctx context.Context, tx pgx.Tx) (bool, error) {
	var table, read, advance bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.identity_read_floors') IS NOT NULL,
 to_regprocedure('public.identity_retained_after(uuid)') IS NOT NULL,
 to_regprocedure('public.advance_identity_read_floor()') IS NOT NULL`).Scan(&table, &read, &advance); err != nil {
		return false, err
	}
	if !table && !read && !advance {
		return false, nil
	}
	if !table || !read || !advance {
		return false, apiError{503, "identity_binding_not_ready", "Identity retention is temporarily unavailable. Retry shortly."}
	}
	return true, nil
}

func identityReadCutoff(ctx context.Context, tx pgx.Tx, requested time.Time, days int) (time.Time, error) {
	ready, err := identityReadFloorAvailable(ctx, tx)
	if err != nil || !ready {
		return requested, err
	}
	var floor time.Time
	if err = tx.QueryRow(ctx, `SELECT greatest(public.identity_retained_after(nullif(current_setting('milvago.organization_id',true),'')::uuid),
 statement_timestamp()-$1::integer*interval '24 hours')`, days).Scan(&floor); err != nil {
		return requested, identityBindingProtocolError(err)
	}
	return floor, nil
}
