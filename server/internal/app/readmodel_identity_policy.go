package app

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

type readmodelIdentityPolicy struct {
	Days     int
	Revision int64
	LockedBy string
}

func readReadmodelIdentityPolicy(ctx context.Context, tx pgx.Tx, org string) (readmodelIdentityPolicy, error) {
	app := &App{}
	policy, err := app.readPrivacyWith(ctx, tx, org, func(ctx context.Context, tx pgx.Tx, tenant string) ([]byte, int64, error) {
		if _, err := tx.Exec(ctx, sqlSetOrganizationContext, tenant); err != nil {
			return nil, 0, err
		}
		var raw []byte
		var revision int64
		err := tx.QueryRow(ctx, `SELECT configuration,revision FROM public.readmodel_privacy_level($1)`, tenant).Scan(&raw, &revision)
		return raw, revision, err
	})
	if err == nil && (policy.Config.IdentityDays < 7 || policy.Config.IdentityDays > maxDataRetentionDays) {
		err = errors.New("invalid projection identity retention horizon")
	}
	return readmodelIdentityPolicy{policy.Config.IdentityDays, policy.Revision, policy.LockedBy}, err
}
