package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func historicalInventorySourceEntryBody() (string, error) {
	parts := strings.Split(eventRegistrySQL, "$register$")
	if len(parts) != 3 {
		return "", errHistoricalArtifactEvidence
	}
	digest := sha256.Sum256([]byte(strings.ReplaceAll(parts[1], "\r\n", "\n")))
	query := strings.ReplaceAll(historicalEventSourceEvidenceSQL, "$1", "(SELECT api_role FROM public.historical_budget WHERE singleton)")
	query = strings.ReplaceAll(query, "$2", quoteLiteral(hex.EncodeToString(digest[:])))
	return "BEGIN RETURN (" + query + ") AND (" + historicalInventoryWebOrderSQL + "); END", nil
}

func historicalInventorySourceGuard() historicalSourceEntry {
	return historicalSourceEntry{name: "historical_inventory_source_ready", lock: "milvago/history/inventory-source-entry", body: historicalInventorySourceEntryBody, check: requireHistoricalInventoryWebSource}
}

func initializeHistoricalInventorySourceEntry(ctx context.Context, pool *pgxpool.Pool, role string) error {
	return historicalInventorySourceGuard().initialize(ctx, pool, role)
}

func requireHistoricalInventorySourceEntry(ctx context.Context, tx pgx.Tx, role string) error {
	if err := historicalInventorySourceGuard().require(ctx, tx, role); err != nil {
		return fmt.Errorf("inventory web source: %w", err)
	}
	if err := requireHistoricalEventRetention(ctx, tx, role); err != nil {
		return fmt.Errorf("inventory retention: %w", err)
	}
	if err := requireHistoricalInventoryWebParts(ctx, tx); err != nil {
		return fmt.Errorf("inventory web staging: %w", err)
	}
	if err := requireHistoricalInventoryNativeParts(ctx, tx); err != nil {
		return fmt.Errorf("inventory native staging: %w", err)
	}
	if err := requireDiscoveryObservationReadIndex(ctx, tx); err != nil {
		return fmt.Errorf("inventory observation index: %w", err)
	}
	var ready bool
	if err := tx.QueryRow(ctx, `SELECT public.discovery_observation_storage_ready()`).Scan(&ready); err != nil || !ready {
		return fmt.Errorf("inventory observation storage: %w", errHistoricalArtifactEvidence)
	}
	return requireAdditionalInventoryHistoryReady(ctx, tx)
}
