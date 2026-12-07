//go:build !commercial

package app

import (
	"context"
	"github.com/jackc/pgx/v5"
	"time"
)

func requireAdditionalInventoryHistoryReady(context.Context, pgx.Tx) error { return nil }

func historicalAdditionalInventoryCoverage(context.Context, pgx.Tx, string, string) (time.Time, error) {
	return time.Time{}, nil
}

func externalDiscoveryScopeAllowed(string) bool { return true }

func initializeInventoryObservationHistory(context.Context, pgx.Tx, string) error { return nil }

func historicalAdditionalInventoryScope(context.Context, pgx.Tx, string, string, time.Time) (bool, error) {
	return false, nil
}

func historicalInventoryObservationAllowed(discoveryReport, bool) bool { return true }
