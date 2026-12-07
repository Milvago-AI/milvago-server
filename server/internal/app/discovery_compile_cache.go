package app

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"
)

const discoveryCompileCacheEntries = validationCacheEntries

type discoveryCompileKey = validationCacheKey
type discoveryCompileEntry = validationCacheEntry
type discoveryCompileCache = validationCache

type discoveryCatalogCheck func(context.Context, json.RawMessage) error
type discoveryReportCheck func(context.Context, json.RawMessage, json.RawMessage) error

func validateDiscoveryReportWith(ctx context.Context, cache *discoveryCompileCache, organization string, catalog, report json.RawMessage, compile discoveryCatalogCheck, validate discoveryReportCheck) error {
	// The compile miss and the report check share one total budget. Nested WASM
	// calls inherit this deadline instead of each gaining another two seconds.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(catalog) > 2<<20 {
		return bad("Discovery input exceeds its limits.")
	}
	immutable := append(json.RawMessage(nil), catalog...)
	key := discoveryCompileKey{organization: organization, digest: sha256.Sum256(immutable)}
	if err := cache.ensure(ctx, key, func() error { return compile(ctx, immutable) }); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validate(ctx, immutable, report); err != nil {
		return err
	}
	return ctx.Err()
}

func (a *App) validateDiscoveryReport(ctx context.Context, organization string, catalog, report json.RawMessage) error {
	return validateDiscoveryReportWith(ctx, &a.discoveryCompiles, organization, catalog, report,
		func(ctx context.Context, frozen json.RawMessage) error {
			return discoveryEngine(ctx, map[string]any{"op": "compile", "catalog": frozen}, nil)
		},
		func(ctx context.Context, frozen, report json.RawMessage) error {
			return callDiscoveryEngine(ctx, map[string]any{"catalog": frozen, "report": report}, nil, "discovery_call_prevalidated_report")
		})
}
