package app

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// API sessions need only a boolean, never SELECT on private backfill or receipt
// tables. Keep the owner probe and the installed entry on one evidence contract.
func historicalHealthSourceEntryBody() (string, error) {
	digest, err := historicalHealthHookDigest()
	if err != nil {
		return "", err
	}
	query := strings.ReplaceAll(historicalHealthSourceEvidenceSQL, "$1", "(SELECT api_role FROM public.historical_budget WHERE singleton)")
	query = strings.ReplaceAll(query, "$2", quoteLiteral(digest))
	receipt, err := historicalHealthReceiptDigest()
	if err != nil {
		return "", err
	}
	query = strings.ReplaceAll(query, "$3", quoteLiteral(receipt))
	return "BEGIN RETURN (" + query + "); END", nil
}

func historicalHealthSourceEntry() historicalSourceEntry {
	return historicalSourceEntry{
		name:  "historical_health_source_ready",
		lock:  "milvago/history/health-source-entry",
		body:  historicalHealthSourceEntryBody,
		check: requireHistoricalHealthSource,
	}
}

func requireHistoricalHealthSourceEntry(ctx context.Context, tx pgx.Tx, role string) error {
	return historicalHealthSourceEntry().require(ctx, tx, role)
}

func initializeHistoricalHealthSourceEntry(ctx context.Context, pool *pgxpool.Pool, role string) error {
	return historicalHealthSourceEntry().initialize(ctx, pool, role)
}
