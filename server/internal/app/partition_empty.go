package app

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Days kept beyond the longest retention, so that a day still being purged or
// a small retention increase does not drop and recreate partitions.
const emptyPartitionMarginDays = 7

// dropEmptyPartitions removes days that the row purge has already emptied: each
// attached partition costs planning time in every read. It never removes a row.
// If retention grows meanwhile, prepareRetainedPartitions recreates the days.
// Days beyond maxDataRetentionDays belong to retireExpiredFactGroups.
func dropEmptyPartitions(ctx context.Context, pool *pgxpool.Pool, now time.Time) error {
	horizon, err := partitionHorizonDays(ctx, pool)
	if err != nil {
		return err
	}
	const format = "20060102"
	newest := now.UTC().AddDate(0, 0, -horizon-emptyPartitionMarginDays).Format(format)
	oldest := now.UTC().AddDate(0, 0, -maxDataRetentionDays).Format(format)
	until := time.Now().Add(5 * time.Second)
	// Parents in the order writers lock them.
	for _, group := range [][]string{{"shadow_events", "shadow_content"}, {"detector_health", "detector_candidate_observations"}, {"events"}, {"dlp_decisions"}} {
		rows, err := pool.Query(ctx, `SELECT right(c.relname,8) FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
 JOIN unnest($1::text[]) p(name) ON i.inhparent=to_regclass('public.'||p.name)
 WHERE c.relnamespace='milvago_storage'::regnamespace AND c.relname ~ ('^'||p.name||'_d[0-9]{8}$')
 AND right(c.relname,8)>=$2 AND right(c.relname,8)<$3
 GROUP BY 1 HAVING max(pg_relation_size(c.oid))=0 ORDER BY 1`, group, oldest, newest)
		if err != nil {
			return err
		}
		days, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, day := range days {
			if time.Now().After(until) {
				return nil
			}
			err = dropEmptyPartitionDay(ctx, pool, group, day)
			var busy *pgconn.PgError
			if errors.As(err, &busy) && slices.Contains([]string{"55P03", "40P01", "57014"}, busy.Code) && ctx.Err() == nil {
				// Readers or writers hold the table: leave it to a later pass.
				break
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func dropEmptyPartitionDay(ctx context.Context, pool *pgxpool.Pool, group []string, day string) error {
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	for _, table := range group {
		if _, err = tx.Exec(ctx, `LOCK TABLE ONLY `+pgx.Identifier{"public", table}.Sanitize()+` IN ACCESS EXCLUSIVE MODE`); err != nil {
			return err
		}
	}
	var present []string
	for _, table := range group {
		leaf := pgx.Identifier{"milvago_storage", table + "_d" + day}.Sanitize()
		var size *int64
		// The physical size ignores row security, which would hide the rows of
		// every organization from this role and make a full day look empty.
		if err = tx.QueryRow(ctx, `SELECT pg_relation_size(to_regclass($1))`, leaf).Scan(&size); err != nil {
			return err
		}
		if size == nil {
			continue
		}
		if *size != 0 {
			return nil
		}
		present = append(present, table)
	}
	// Dependent partitions first: their foreign keys point at the other one.
	slices.Reverse(present)
	for _, table := range present {
		leaf := pgx.Identifier{"milvago_storage", table + "_d" + day}.Sanitize()
		if _, err = tx.Exec(ctx, `DELETE FROM milvago_storage.temporal_statistics WHERE table_oid=to_regclass($1)`, leaf); err != nil {
			return err
		}
		if table == "shadow_events" || table == "detector_health" {
			// Only a detached partition can leave a table that others reference.
			if _, err = tx.Exec(ctx, `ALTER TABLE `+pgx.Identifier{"public", table}.Sanitize()+` DETACH PARTITION `+leaf); err != nil {
				return err
			}
		}
		if _, err = tx.Exec(ctx, `DROP TABLE `+leaf); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
