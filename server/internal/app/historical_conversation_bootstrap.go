package app

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func initializeHistoricalConversations(ctx context.Context, pool *pgxpool.Pool, role string) error {
	for _, initialize := range []func(context.Context, *pgxpool.Pool, string) error{
		initializeHistoricalConversationFacts, initializeHistoricalConversationContextFacts, initializeHistoricalConversationLinks,
		initializeHistoricalConversationRawGroups, initializeHistoricalConversationCounts, initializeHistoricalConversationDLPEvents,
		initializeHistoricalConversationSortRuns, initializeHistoricalConversationAliases, initializeHistoricalConversationCanonicalCounts,
		initializeHistoricalConversationMembers, initializeHistoricalConversationDeviceSelections, initializeHistoricalDeviceSelectionAPI, initializeHistoricalDLPSourceEntry, initializeHistoricalConversationAPI, initializeHistoricalConversationSourceEntry,
	} {
		if e := initialize(ctx, pool, role); e != nil {
			return e
		}
	}
	return nil
}

// Catalog-only checks on private storage need no table grants. Source readiness
// crosses its existing narrow runtime definer, not a migration-only checker.
func requireHistoricalConversations(ctx context.Context, tx pgx.Tx, role string) error {
	for _, require := range []func(context.Context, pgx.Tx) error{
		requireHistoricalConversationFacts, requireHistoricalConversationContextFacts, requireHistoricalConversationLinks,
		requireHistoricalConversationRawGroups, requireHistoricalConversationCounts, requireHistoricalConversationDLPEvents,
		requireHistoricalConversationSortRuns, requireHistoricalConversationAliases, requireHistoricalConversationCanonicalCounts,
		requireHistoricalConversationMembers, requireHistoricalConversationDeviceSelections,
	} {
		if e := require(ctx, tx); e != nil {
			return e
		}
	}
	if e := requireHistoricalDLPSourceEntry(ctx, tx, role); e != nil {
		return e
	}
	if e := requireHistoricalConversationSourceEntry(ctx, tx, role); e != nil {
		return e
	}
	if e := requireHistoricalConversationMemberEntry(ctx, tx, role); e != nil {
		return e
	}
	if e := requireHistoricalDeviceSelectionEntries(ctx, tx, role); e != nil {
		return e
	}
	if e := requireHistoricalConversationDLPReceiptEntry(ctx, tx, role); e != nil {
		return e
	}
	return requireHistoricalConversationDLPMatch(ctx, tx, role)
}
