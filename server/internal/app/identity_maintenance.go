package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type identityMaintenanceState struct {
	ExpiryAfter, ErasureAfter string
	NextErasure               bool
}

type identityMaintenancePass struct {
	Organization string
	Erasure      bool
	Expiry       identityBindingErasurePass
	Scan         identityMaintenanceScanPass
	Local        identityErasureLocalPass
	Auxiliary    identityAuxiliaryErasurePass
	Waiting      bool
}

// Each stream has its own organization cursor. Alternating one shared cursor
// would permanently starve half the work when the organization count is even.
func processIdentityMaintenanceBatch(ctx context.Context, pool *pgxpool.Pool, state *identityMaintenanceState, maximum int) (pass identityMaintenancePass, err error) {
	if state == nil || maximum < 1 || maximum > 5000 || (state.ExpiryAfter != "" && !readmodelUUIDPattern.MatchString(state.ExpiryAfter)) || (state.ErasureAfter != "" && !readmodelUUIDPattern.MatchString(state.ErasureAfter)) {
		return pass, errors.New("invalid identity maintenance batch")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err = ctx.Err(); err != nil {
		return pass, err
	}
	pass.Erasure = state.NextErasure
	state.NextErasure = !state.NextErasure
	after := &state.ExpiryAfter
	if pass.Erasure {
		after = &state.ErasureAfter
	}
	org, err := nextIdentityMaintenanceOrganization(ctx, pool, *after)
	if err != nil || org == "" {
		return pass, err
	}
	*after = org
	pass.Organization = org
	if pass.Erasure {
		pass.Scan, err = scanIdentityErasureJobs(ctx, pool, org, 128)
		pass.Waiting = pass.Scan.Waiting
		if err != nil || pass.Waiting || pass.Scan.Subject == "" {
			return pass, err
		}
		if pass.Scan.Phase == "other_artifacts" {
			pass.Auxiliary, err = processIdentityAuxiliaryErasureBatch(ctx, pool, org, pass.Scan.Subject, maximum)
			pass.Waiting = pass.Auxiliary.Waiting
			return pass, err
		}
		pass.Local, err = processIdentityErasureLocalBatch(ctx, pool, org, pass.Scan.Subject, maximum)
		pass.Waiting = pass.Local.Waiting
		return pass, err
	}
	ready, err := identityMaintenanceOrganizationReady(ctx, pool, org)
	if err != nil {
		return pass, err
	}
	if !ready {
		pass.Waiting = true
		return pass, nil
	}
	pass.Expiry, err = expireIdentityBindingMetadataBatch(ctx, pool, org, maximum)
	pass.Waiting = pass.Expiry.Waiting
	return pass, err
}

func nextIdentityMaintenanceOrganization(ctx context.Context, pool *pgxpool.Pool, after string) (string, error) {
	query := `SELECT id::text FROM public.organizations ORDER BY id LIMIT 1`
	args := []any{}
	if after != "" {
		query = `SELECT id::text FROM public.organizations WHERE id>$1::uuid ORDER BY id LIMIT 1`
		args = append(args, after)
	}
	var org string
	err := pool.QueryRow(ctx, query, args...).Scan(&org)
	if errors.Is(err, pgx.ErrNoRows) && after != "" {
		err = pool.QueryRow(ctx, `SELECT id::text FROM public.organizations ORDER BY id LIMIT 1`).Scan(&org)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return org, err
}

func identityMaintenanceOrganizationReady(ctx context.Context, pool *pgxpool.Pool, org string) (bool, error) {
	tx, err := beginReadmodelWork(ctx, pool, org)
	if err != nil {
		return false, err
	}
	defer rollbackReadmodelWork(tx)
	if err = requireIdentityErasureAPI(ctx, tx); err != nil {
		return false, err
	}
	var ready bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.identity_binding_bootstrap WHERE organization_id=$1 AND complete)`, org).Scan(&ready)
	return ready, err
}
