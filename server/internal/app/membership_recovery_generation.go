package app

import (
	"context"
	_ "embed"

	"github.com/jackc/pgx/v5"
)

//go:embed membership_recovery_generation.sql
var membershipRecoveryGenerationSQL string

// Recovery must distinguish a revoked membership from a later reinvitation of
// the same person. Roles may change without replacing that membership identity.
// This is storage preparation, not current-identity or replay authorization.
func initializeMembershipRecoveryGenerations(ctx context.Context, tx pgx.Tx) (resultErr error) {
	var previousPath string
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.current_setting('search_path')`).Scan(&previousPath); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('search_path','pg_catalog,public,pg_temp',true)`); err != nil {
		return err
	}
	defer func() {
		_, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('search_path',$1,true)`, previousPath)
		if resultErr == nil {
			resultErr = err
		}
	}()
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.membership_recovery_profile') IS NOT NULL`).Scan(&exists); err != nil {
		return err
	}
	if exists {
		if err := validateMembershipRecoveryProfile(ctx, tx); err != nil {
			return err
		}
		if err := validateMembershipRecoveryGenerationGuard(ctx, tx); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, membershipRecoveryGenerationSQL); err != nil {
		return err
	}
	if !exists {
		if _, err := tx.Exec(ctx, membershipRecoveryProfileSQL); err != nil {
			return err
		}
	}
	return validateMembershipRecoveryProfile(ctx, tx)
}
