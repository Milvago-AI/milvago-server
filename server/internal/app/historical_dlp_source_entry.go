package app

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func historicalDLPSourceEntryBody() (string, error) {
	digest, err := historicalDLPHookDigest()
	if err != nil {
		return "", err
	}
	query := strings.ReplaceAll(historicalDLPSourceEvidenceSQL, "$1", "(SELECT api_role FROM public.historical_budget WHERE singleton)")
	query = strings.ReplaceAll(query, "$2", quoteLiteral(digest))
	fk := strings.ReplaceAll(dlpEventLinkReferenceSQL, "$1", "'public.dlp_decisions'")
	return "BEGIN RETURN (" + query + ") AND (" + fk + "); END", nil
}

func historicalDLPSourceEntry() historicalSourceEntry {
	return historicalSourceEntry{
		name:  "historical_dlp_source_ready",
		lock:  "milvago/history/dlp-source-entry",
		body:  historicalDLPSourceEntryBody,
		check: requireHistoricalDLPSource,
	}
}

func requireHistoricalDLPSourceEntry(ctx context.Context, tx pgx.Tx, role string) error {
	return historicalDLPSourceEntry().require(ctx, tx, role)
}

func initializeHistoricalDLPSourceEntry(ctx context.Context, pool *pgxpool.Pool, role string) error {
	return historicalDLPSourceEntry().initialize(ctx, pool, role)
}
