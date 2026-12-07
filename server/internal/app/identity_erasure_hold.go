package app

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func requireIdentityAssociationAvailable(ctx context.Context, tx pgx.Tx, org, digest string) error {
	if !readmodelUUIDPattern.MatchString(org) || len(digest) != 64 {
		return errors.New("invalid identity association hold scope")
	}
	for _, r := range digest {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return errors.New("invalid identity association digest")
		}
	}
	var installed, entry bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.conversation_erasure_jobs') IS NOT NULL,to_regprocedure('public.require_identity_not_erasing(uuid,text)') IS NOT NULL`).Scan(&installed, &entry); err != nil {
		return err
	}
	if !installed && !entry {
		return nil
	}
	if !installed || !entry {
		return errors.New("identity erasure hold protocol is unavailable")
	}
	_, err := tx.Exec(ctx, `SELECT public.require_identity_not_erasing($1,$2)`, org, digest)
	var failure *pgconn.PgError
	if errors.As(err, &failure) && failure.Code == "55000" && failure.ConstraintName == "milvago_identity_erasure_pending" {
		return apiError{409, "identity_erasure_pending", "Identity erasure is still in progress."}
	}
	return err
}
