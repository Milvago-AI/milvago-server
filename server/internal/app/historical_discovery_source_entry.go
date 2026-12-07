package app

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func historicalDiscoverySourceEntryBody() (string, error) {
	admission := strings.ReplaceAll(historicalDiscoveryAdmissionEvidenceSQL, "$1", "(SELECT api_role FROM public.historical_budget WHERE singleton)")
	admission = strings.ReplaceAll(admission, "$2", quoteLiteral(historicalDiscoveryAdmissionDigest()))
	return "BEGIN RETURN (" + historicalDiscoveryNativeSQL + ") AND (" + admission + ") AND (" + historicalDiscoveryOrderSQL + "); END", nil
}

func historicalDiscoverySourceEntry() historicalSourceEntry {
	return historicalSourceEntry{
		name:  "historical_discovery_source_ready",
		lock:  "milvago/history/discovery-source-entry",
		body:  historicalDiscoverySourceEntryBody,
		check: requireHistoricalDiscoverySource,
	}
}

func requireHistoricalDiscoverySourceEntry(ctx context.Context, tx pgx.Tx, role string) error {
	return historicalDiscoverySourceEntry().require(ctx, tx, role)
}

func initializeHistoricalDiscoverySourceEntry(ctx context.Context, pool *pgxpool.Pool, role string) error {
	return historicalDiscoverySourceEntry().initialize(ctx, pool, role)
}
