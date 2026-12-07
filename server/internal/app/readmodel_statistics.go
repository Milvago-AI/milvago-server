package app

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var readmodelStatisticsParents = []string{
	"readmodel_presence_day_buckets", "readmodel_presence_days",
	"readmodel_presence_account_day_buckets", "readmodel_presence_account_days",
	"readmodel_presence_buckets", "readmodel_presence_hours",
	"readmodel_presence_account_buckets", "readmodel_presence_account_hours",
	"readmodel_work", "readmodel_backfills",
	"readmodel_conversation_correlations", "readmodel_conversation_coverage",
	"readmodel_conversation_starts", "readmodel_chronology_coverage",
	"readmodel_conversation_routes", "readmodel_conversation_route_hours", "readmodel_conversation_routes_coverage",
	"readmodel_presence_snapshots", "readmodel_presence_snapshot_rows",
	"readmodel_presence_history", "readmodel_presence_history_rows",
	"readmodel_presence_history_epochs", "readmodel_presence_history_keys",
	"readmodel_conversation_raw", "readmodel_conversation_raw_stage",
	"readmodel_conversation_global", "readmodel_conversation_global_stage",
	"readmodel_conversation_global_bootstrap", "readmodel_conversation_global_coverage",
	"readmodel_conversation_global_epoch", "readmodel_conversation_global_retirement",
	"readmodel_content_hours", "readmodel_content_coverage",
	"readmodel_legacy_overview_buckets", "readmodel_legacy_overview_rows", "readmodel_legacy_overview_coverage",
	"readmodel_shadow_overview_work", "readmodel_shadow_overview_buckets", "readmodel_shadow_overview_rows", "readmodel_shadow_overview_coverage",
	"readmodel_discovery_current_work", "readmodel_discovery_current_buckets", "readmodel_discovery_current_rows", "readmodel_discovery_current_coverage",
	"health_projection_work", "health_projection_backfills", "health_provider_backfills",
	"health_provider_device_totals", "health_provider_totals", "health_provider_epochs",
	"health_provider_observations",
}

// Autovacuum updates leaf statistics, but cannot update the inherited statistics
// used by parent queries. Sample one model parent per privileged maintenance pass.
func refreshReadmodelStatistics(ctx context.Context, pool *pgxpool.Pool) error {
	var name string
	if err := pool.QueryRow(ctx, `SELECT coalesce((SELECT c.relname FROM unnest($1::text[]) wanted(name)
 JOIN pg_class c ON c.oid=to_regclass('public.'||wanted.name)
 LEFT JOIN milvago_storage.temporal_statistics s ON s.table_oid=c.oid
 WHERE c.relkind IN ('p','r') AND c.relowner=current_user::regrole
 AND (s.analyzed_at IS NULL OR s.analyzed_at<clock_timestamp()-interval '10 minutes')
 ORDER BY s.analyzed_at NULLS FIRST,array_position($1::text[],c.relname::text) LIMIT 1),'')`, readmodelStatisticsParents).Scan(&name); err != nil {
		return err
	}
	if name == "" {
		return nil
	}
	return analyzeReadmodelParentMode(ctx, pool, name, true)
}

func analyzeReadmodelParent(ctx context.Context, pool *pgxpool.Pool, name string) error {
	return analyzeReadmodelParentMode(ctx, pool, name, false)
}

// A rolling installation may not have installed every optional consumer yet.
// Keep the allowlist complete without making absence block other model parents.
func analyzeReadmodelParentMode(ctx context.Context, pool *pgxpool.Pool, name string, dueOnly bool) error {
	allowed := false
	for _, parent := range readmodelStatisticsParents {
		allowed = allowed || name == parent
	}
	if !allowed {
		return errors.New("invalid model statistics relation")
	}
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return err
	}
	qualified := pgx.Identifier{"public", name}.Sanitize()
	var oid uint32
	var owned bool
	if err = tx.QueryRow(ctx, `SELECT oid,relkind IN ('p','r') AND relowner=current_user::regrole FROM pg_class WHERE oid=to_regclass($1)`, qualified).Scan(&oid, &owned); errors.Is(err, pgx.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	} else if !owned {
		return errors.New("model statistics require the storage owner")
	}
	// Replicas must not sample the same parent simultaneously. This transaction
	// owns the lease through ANALYZE and publication of the maintenance timestamp.
	var acquired bool
	if err = tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('milvago/readmodel-statistics/'||$1::oid::text,0))`, oid).Scan(&acquired); err != nil || !acquired {
		return err
	}
	if dueOnly {
		var due bool
		if err = tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM milvago_storage.temporal_statistics
 WHERE table_oid=$1 AND analyzed_at>=clock_timestamp()-interval '10 minutes')`, oid).Scan(&due); err != nil || !due {
			return err
		}
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY `+qualified+` IN ACCESS SHARE MODE`); err != nil {
		return err
	}
	if err = tx.QueryRow(ctx, `SELECT oid=$2 AND relowner=current_user::regrole AND relkind IN ('p','r')
 FROM pg_class WHERE oid=to_regclass($1)`, qualified, oid).Scan(&owned); err != nil || !owned {
		return errors.Join(errors.New("model statistics target changed during admission"), err)
	}
	if _, err = tx.Exec(ctx, `ANALYZE (BUFFER_USAGE_LIMIT '8MB') ONLY `+qualified); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO milvago_storage.temporal_statistics(table_oid) VALUES(to_regclass($1))
 ON CONFLICT(table_oid) DO UPDATE SET analyzed_at=clock_timestamp()`, "public."+name); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
