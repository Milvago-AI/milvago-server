package app

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func historicalConversationSourceEntry() historicalSourceEntry {
	return historicalSourceEntry{name: "historical_conversation_source_ready", lock: "milvago/history/conversation-source-entry",
		body: func() (string, error) {
			contextQuery := strings.ReplaceAll(historicalConversationContextIndexSQL, "$1", quoteLiteral(`NOTkind='navigation'::textANDconversation_id=''::textANDcorrelation_id=''::text`))
			linksQuery := strings.ReplaceAll(historicalConversationDLPLinksSQL, "$1", quoteLiteral(`(organization_id = (NULLIF(current_setting('milvago.organization_id'::text, true), ''::text))::uuid)`))
			return "BEGIN RETURN (" + contextQuery + ") AND (" + linksQuery + ") AND (" + historicalConversationDLPIndexSQL + "); END", nil
		}, check: func(ctx context.Context, tx pgx.Tx, role string) error {
			if e := requireHistoricalConversationContextIndex(ctx, tx); e != nil {
				return e
			}
			return requireHistoricalConversationDLPIndex(ctx, tx)
		}}
}

func initializeHistoricalConversationSourceEntry(ctx context.Context, pool *pgxpool.Pool, role string) error {
	return historicalConversationSourceEntry().initialize(ctx, pool, role)
}

func requireHistoricalConversationSourceEntry(ctx context.Context, tx pgx.Tx, role string) error {
	return historicalConversationSourceEntry().require(ctx, tx, role)
}
