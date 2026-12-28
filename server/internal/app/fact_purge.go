package app

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const factPurgeBatchSize = 5000

// The closed set supplies SQL identifiers and predicates. Only tenant, clock,
// and policy cutoff are parameters; caller-supplied SQL is never accepted.
func boundedFactPurgeSQL(table string) (string, error) {
	var predicate string
	switch table {
	case "shadow_events", "events", "audit":
		predicate = "occurred_at<$3"
	case "shadow_content":
		predicate = "expires_at<$2"
	case "dlp_decisions", "discovery_events":
		predicate = "expires_at<$2 OR occurred_at<$3"
	case "detector_health":
		predicate = "expires_at<$2 OR (expires_at IS NULL AND received_at<$2-interval '30 days') OR received_at<$3"
	default:
		return "", errors.New("invalid fact purge relation")
	}
	spec, err := factStorageTable(table)
	if table == "discovery_events" {
		spec = factStorageSpec{table: table, key: "id", at: "occurred_at"}
		err = nil
	}
	if err != nil {
		return "", err
	}
	columns := spec.columns()
	if table == "discovery_events" {
		columns = []string{"organization_id", "id", "occurred_at"}
	}
	var match []string
	for _, column := range columns {
		name := pgx.Identifier{column}.Sanitize()
		match = append(match, "d."+name+"=b."+name)
	}
	qualified := pgx.Identifier{"public", table}.Sanitize()
	at := pgx.Identifier{spec.at}.Sanitize()
	lock := " FOR UPDATE SKIP LOCKED"
	if table == "audit" {
		// SELECT FOR UPDATE requires UPDATE privilege, which the append-only
		// audit role deliberately lacks. Immutable audit keys remain valid;
		// DELETE acquires row locks under this transaction's short timeout.
		lock = ""
	}
	// Scalar bounds preserve initial partition pruning even when PostgreSQL
	// chooses a hash/merge join to the selected keys. Key equality stays exact.
	return `WITH due AS MATERIALIZED (SELECT ` + strings.Join(columns, ",") + ` FROM ` + qualified + `
 WHERE organization_id=$1 AND $2::timestamptz IS NOT NULL AND $3::timestamptz IS NOT NULL AND (` + predicate + `) ORDER BY ` + at + `,` + strings.Join(columns, ",") + ` LIMIT 5000` + lock + `)
 DELETE FROM ` + qualified + ` d USING due b WHERE d.organization_id=$1
 AND d.` + at + `>=(SELECT min(` + at + `) FROM due) AND d.` + at + `<=(SELECT max(` + at + `) FROM due)
 AND ` + strings.Join(match, " AND "), nil
}

// Rows and their audit commit together. The shared privacy barrier and policy
// row lock keep an administrative change from racing this bounded decision.
func (a *App) purgeFactBatch(ctx context.Context, org, table string) (int64, error) {
	return a.purgeFactRows(ctx, org, table, factPurgeBatchSize)
}

func (a *App) purgeFactRows(ctx context.Context, org, table string, limit int) (int64, error) {
	query, err := boundedFactPurgeSQL(table)
	if err != nil {
		return 0, err
	}
	query = strings.Replace(query, " LIMIT 5000", " LIMIT "+strconv.Itoa(limit), 1)
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := tenantTx(ctx, a.db, org)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return 0, err
	}
	if err = sharedBarrier(ctx, tx, org, true); err != nil {
		return 0, err
	}
	if table == "shadow_events" || table == "shadow_content" {
		if err = pinConversationGlobalSourceScope(ctx, tx, org); err != nil {
			return 0, err
		}
	}
	var now time.Time
	var days, auditDays int
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp(),retention_days,audit_retention_days FROM public.settings WHERE organization_id=$1 FOR SHARE`, org).Scan(&now, &days, &auditDays); err != nil {
		return 0, err
	}
	if table == "audit" {
		days = auditDays
	}
	cutoff := now.UTC().AddDate(0, 0, -days)
	if table == "events" || table == "detector_health" {
		// Increasing policy cannot restore a prefix that already expired. Purge
		// against the same committed floor used by the legacy and health readers.
		var retained time.Time
		if err = tx.QueryRow(ctx, `SELECT public.conversation_retained_after()`).Scan(&retained); err != nil {
			return 0, err
		}
		if retained.After(cutoff) {
			cutoff = retained
		}
	}
	if table == "audit" {
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.purge_audit_before',$1,true)`, cutoff.Format(time.RFC3339Nano)); err != nil {
			return 0, err
		}
	}
	tag, err := tx.Exec(ctx, query, org, now, cutoff)
	if err != nil {
		return 0, err
	}
	if tag.RowsAffected() > 0 {
		if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details) VALUES($1,'system','retention.purge','organization',jsonb_build_object($2::text,$3::bigint))`, org, table, tag.RowsAffected()); err != nil {
			return 0, err
		}
	}
	return tag.RowsAffected(), tx.Commit(ctx)
}

func (a *App) purgeExpiredFactBatches(ctx context.Context, org string) error {
	// Purge dependents first so an independent shorter expiry is respected.
	for _, table := range []string{"shadow_content", "dlp_decisions", "discovery_events", "detector_health", "shadow_events", "events", "audit"} {
		limit := factPurgeBatchSize
		for {
			count, err := a.purgeFactRows(ctx, org, table, limit)
			// Cascades make a full batch exceed the statement timeout on a slow
			// disk. Shrink it: failing here would keep every expired row.
			var timeout *pgconn.PgError
			if errors.As(err, &timeout) && timeout.Code == "57014" && ctx.Err() == nil && limit > 40 {
				limit /= 5
				continue
			}
			if err != nil {
				return err
			}
			if count < int64(limit) {
				break
			}
		}
	}
	return nil
}
