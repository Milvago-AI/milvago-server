package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Keep installation atomic while the default schema adoption is still separate.
// A partial cache never causes a source ACK or a fallback serving query.
func initializeReadmodelHealthAggregate(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	for _, initialize := range []func(context.Context, pgx.Tx, string, string) error{
		initializeReadmodelHealth, initializeReadmodelHealthEpoch, initializeReadmodelHealthTotals, initializeReadmodelHealthClassify,
		initializeReadmodelHealthObservationDeltas, initializeHealthProviderBackfill, initializeReadmodelHealthRead, initializeReadmodelHealthHistory,
	} {
		if err := initialize(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
	}
	return nil
}

const healthMaintenanceStages = 5

// One stage owns bounded independent commits. Publication, clock changes,
// policy repair and sparse bootstrap all get progress under continuous traffic.
func processHealthMaintenanceStage(ctx context.Context, pool *pgxpool.Pool, org string, stage int) (bool, error) {
	if stage < 0 || stage >= healthMaintenanceStages {
		return false, errors.New("invalid health maintenance stage")
	}
	switch stage {
	case 0:
		return processHealthProjectionBurst(ctx, pool, org, 1)
	case 1, 2:
		pass, err := advanceHealthProviderReports(ctx, pool, org, stage == 1)
		return pass.Classified > 0 || pass.Removed > 0, err
	case 3:
		day, alreadyReady, err := planHealthProviderBackfill(ctx, pool, org, true)
		if errors.Is(err, pgx.ErrNoRows) {
			if alreadyReady {
				return false, nil
			}
			_, err = certifyHealthProviderCoverage(ctx, pool, org)
			if conversationRetirementLockBusy(err) {
				return false, nil
			}
			return false, err
		}
		if err != nil {
			return false, err
		}
		pass, err := enqueueHealthProviderBackfill(ctx, pool, org, day)
		return pass.Reports > 0 || pass.Complete, err
	default:
		removed, err := purgeHealthProviderObservationsBatch(ctx, pool, org, 500)
		return removed > 0, err
	}
}

// Keep the 32-report page for ordinary tenant rotation. A bounded burst for a
// single organization uses a wider page and still releases locks on each commit.
func processHealthProjectionBurst(ctx context.Context, pool *pgxpool.Pool, org string, maximumPages int) (bool, error) {
	if maximumPages < 1 || maximumPages > 8 {
		return false, errors.New("invalid health publication burst")
	}
	pageLimit := 32
	if maximumPages > 1 {
		pageLimit = maxHealthPublicationPage
	}
	deadline := time.Now().Add(800 * time.Millisecond)
	changed := false
	for page := 0; page < maximumPages; page++ {
		pass, err := processHealthProjectionMany(ctx, pool, org, pageLimit, pageLimit)
		changed = changed || pass.Reports > 0 || pass.Completed > 0
		if err != nil {
			return changed, err
		}
		if pass.Reports < pageLimit || !time.Now().Before(deadline) {
			break
		}
	}
	return changed, nil
}
