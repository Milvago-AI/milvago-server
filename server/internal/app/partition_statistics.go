package app

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func analyzeCopiedTemporalStorage(ctx context.Context, pool *pgxpool.Pool) error {
	return analyzeCopiedStorageRelation(ctx, pool, "discovery_events")
}

func analyzeCopiedStorageRelation(ctx context.Context, pool *pgxpool.Pool, table string) error {
	if table != "discovery_events" && table != "shadow_events" && table != "shadow_content" && table != "detector_health" && table != "detector_candidate_observations" && table != "events" && table != "audit" && table != "dlp_decisions" {
		return errors.New("invalid copied statistics relation")
	}
	var staged bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, "milvago_storage."+table).Scan(&staged); err != nil {
		return err
	}
	if !staged {
		return nil
	}
	rows, err := pool.Query(ctx, `SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
 WHERE i.inhparent=to_regclass($1) AND pg_relation_size(c.oid)>0
 AND NOT EXISTS(SELECT 1 FROM milvago_storage.temporal_statistics s WHERE s.table_oid=c.oid) ORDER BY c.relname`, "milvago_storage."+table)
	if err != nil {
		return err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, name := range names {
		if err = analyzeTemporalRelation(ctx, pool, "milvago_storage", name); err != nil {
			return err
		}
	}
	return analyzeTemporalRelation(ctx, pool, "milvago_storage", table)
}

// Leaf autovacuum cannot refresh inherited statistics on a partitioned parent.
// At most one dirty leaf and the parent are sampled per maintenance pass.
func refreshTemporalStatistics(ctx context.Context, pool *pgxpool.Pool) error {
	var leaf string
	if err := pool.QueryRow(ctx, `SELECT coalesce((SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
 LEFT JOIN milvago_storage.temporal_statistics s ON s.table_oid=c.oid
 JOIN pg_stat_all_tables activity ON activity.relid=c.oid
 WHERE i.inhparent IN ('public.discovery_events'::regclass,'public.shadow_events'::regclass,'public.shadow_content'::regclass,'public.detector_health'::regclass,'public.detector_candidate_observations'::regclass,'public.events'::regclass,'public.audit'::regclass,'public.dlp_decisions'::regclass) AND pg_relation_size(c.oid)>0
 AND (s.table_oid IS NULL OR activity.n_mod_since_analyze>0)
 AND (s.analyzed_at IS NULL OR s.analyzed_at<clock_timestamp()-interval '1 hour')
 ORDER BY s.analyzed_at NULLS FIRST,c.relname LIMIT 1),'')`).Scan(&leaf); err != nil {
		return err
	}
	if leaf != "" {
		if err := analyzeTemporalRelation(ctx, pool, "milvago_storage", leaf); err != nil {
			return err
		}
	}
	var parentDue string
	if err := pool.QueryRow(ctx, `SELECT coalesce((SELECT c.relname FROM pg_class c LEFT JOIN milvago_storage.temporal_statistics s ON s.table_oid=c.oid
 WHERE c.oid IN ('public.discovery_events'::regclass,'public.shadow_events'::regclass,'public.shadow_content'::regclass,'public.detector_health'::regclass,'public.detector_candidate_observations'::regclass,'public.events'::regclass,'public.audit'::regclass,'public.dlp_decisions'::regclass)
 AND (s.analyzed_at IS NULL OR s.analyzed_at<clock_timestamp()-interval '10 minutes')
 ORDER BY s.analyzed_at NULLS FIRST,c.relname LIMIT 1),'')`).Scan(&parentDue); err != nil {
		return err
	}
	if parentDue != "" {
		return analyzeTemporalRelation(ctx, pool, "public", parentDue)
	}
	return nil
}

func analyzeTemporalRelation(ctx context.Context, pool *pgxpool.Pool, schema, name string) error {
	if schema != "public" && schema != "milvago_storage" {
		return errors.New("invalid statistics schema")
	}
	allowed := false
	for _, table := range []string{"discovery_events", "shadow_events", "shadow_content", "detector_health", "detector_candidate_observations", "events", "audit", "dlp_decisions"} {
		prefix := table + "_d"
		if table == "audit" {
			prefix = "audit_m"
		}
		allowed = allowed || name == table || name == table+"_overflow" || strings.HasPrefix(name, prefix)
	}
	if !allowed {
		return errors.New("invalid statistics relation")
	}
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var safe bool
	qualified := pgx.Identifier{schema, name}.Sanitize()
	if err = tx.QueryRow(ctx, `WITH parents AS (SELECT to_regclass(s||'.'||t) AS id FROM unnest(ARRAY['public','milvago_storage'])s CROSS JOIN unnest(ARRAY['discovery_events','shadow_events','shadow_content','detector_health','detector_candidate_observations','events','audit','dlp_decisions'])t)
 SELECT c.relowner=current_user::regrole AND (c.oid IN (SELECT id FROM parents)
 OR EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid AND inhparent IN (SELECT id FROM parents)))
 FROM pg_class c WHERE c.oid=to_regclass($1)`, qualified).Scan(&safe); err != nil {
		return err
	}
	if !safe {
		return errors.New("statistics target is not owned temporal storage")
	}
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `ANALYZE (BUFFER_USAGE_LIMIT '8MB') ONLY `+qualified); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO milvago_storage.temporal_statistics(table_oid) VALUES(to_regclass($1)) ON CONFLICT(table_oid) DO UPDATE SET analyzed_at=clock_timestamp()`, qualified); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
