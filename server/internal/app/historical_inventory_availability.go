package app

import (
	"context"
	"github.com/jackc/pgx/v5"
	"time"
)

func historicalInventoryAvailableFrom(ctx context.Context, tx pgx.Tx, role string, session *Session) (time.Time, error) {
	var available time.Time
	if session == nil {
		return available, errHistoricalArtifactEvidence
	}
	if err := tx.QueryRow(ctx, `SELECT public.discovery_observations_covered_from($1)`, session.OrganizationID).Scan(&available); err != nil {
		return time.Time{}, err
	}
	if hasPermission(session.Permissions, permEventsRead) {
		extra, err := historicalAdditionalInventoryCoverage(ctx, tx, session.OrganizationID, role)
		if err != nil {
			return time.Time{}, err
		}
		if extra.After(available) {
			available = extra
		}
	}
	cutoff, err := historicalEventReadCutoff(ctx, tx, role)
	if err != nil {
		return time.Time{}, err
	}
	if cutoff.After(available) {
		available = cutoff
	}
	return available.UTC(), nil
}
