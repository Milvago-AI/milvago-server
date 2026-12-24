package app

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This process has no listener, identity client, content keys or runtime pool.
// Its single privileged connection only maintains the closed storage relations.
func RunPartitionMaintenance(ctx context.Context, c Config, log *slog.Logger) error {
	config, err := pgxpool.ParseConfig(c.MigrationURL)
	if err != nil {
		return errors.New("invalid partition maintenance database configuration")
	}
	config.MaxConns, config.MinConns = 1, 0
	config.ConnConfig.RuntimeParams["application_name"] = "milvago-partitions"
	installDatabaseDurabilityGuard(config.ConnConfig)
	pool, err := openRecoveryOperationalPool(ctx, c, config)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, errRecoveryBootProof) {
			return errRecoveryBootProof
		}
		return errors.New("could not initialize the partition maintenance connection")
	}
	defer pool.Close()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		pass, cancel := context.WithTimeout(ctx, 30*time.Second)
		var now time.Time
		err = pool.QueryRow(pass, `SELECT clock_timestamp()`).Scan(&now)
		if err == nil {
			err = maintainFuturePartitions(pass, pool, now)
		}
		if err == nil {
			err = prepareRetainedPartitions(pass, pool, now)
		}
		if err == nil {
			err = retireExpiredTemporalPartitions(pass, pool)
		}
		if err == nil {
			err = retireExpiredFactGroups(pass, pool)
		}
		if err == nil {
			err = dropEmptyPartitions(pass, pool, now)
		}
		if err == nil {
			err = refreshTemporalStatistics(pass, pool)
		}
		if err == nil {
			err = refreshReadmodelStatistics(pass, pool)
		}
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			// Connection errors can embed a DSN. Keep credentials and source SQL
			// out of logs; readiness and the closed task identify the failed work.
			log.Error("partition maintenance failed; retrying in one minute")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// The hard admission ceiling applies to every organization, even one created
// concurrently. Shorter tenant retention is handled by its own bounded purge;
// this retirement cannot race a policy increase and drop newly authorized data.
func retireExpiredTemporalPartitions(ctx context.Context, pool *pgxpool.Pool) error {
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	cutoff := now.UTC().AddDate(0, 0, -maxDataRetentionDays)
	rows, err := pool.Query(ctx, `SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
 WHERE i.inhparent='public.discovery_events'::regclass AND c.relnamespace='milvago_storage'::regnamespace
 AND c.relname ~ '^discovery_events_d[0-9]{8}$' AND c.relname<$1 ORDER BY c.relname LIMIT 32`, "discovery_events_d"+cutoff.Format("20060102"))
	if err != nil {
		return err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	drainUntil := time.Now().Add(5 * time.Second)
	for _, name := range names {
		for batch := 0; batch < 32; batch++ {
			done, err := retireTemporalPartitionBatch(ctx, pool, name, cutoff)
			if err != nil {
				return err
			}
			if done || time.Now().After(drainUntil) {
				break
			}
		}
		if time.Now().After(drainUntil) {
			break
		}
	}
	return nil
}

func retireTemporalPartition(ctx context.Context, pool *pgxpool.Pool, name string, cutoff time.Time) error {
	_, err := retireTemporalPartitionBatch(ctx, pool, name, cutoff)
	return err
}

func retireTemporalPartitionBatch(ctx context.Context, pool *pgxpool.Pool, name string, cutoff time.Time) (bool, error) {
	const prefix = "discovery_events_d"
	if !strings.HasPrefix(name, prefix) || len(name) != len(prefix)+8 {
		return false, errors.New("invalid retirement partition name")
	}
	day, err := time.Parse("20060102", strings.TrimPrefix(name, prefix))
	if err != nil || day.AddDate(0, 0, 1).After(cutoff) {
		return false, errors.New("partition is not fully outside the admission horizon")
	}
	return retireFactGroupDay(ctx, pool, "discovery_events", day, cutoff)
}

func maintainFuturePartitions(ctx context.Context, pool *pgxpool.Pool, now time.Time) error {
	var ready bool
	if err := pool.QueryRow(ctx, `SELECT complete FROM milvago_storage.temporal_backfills WHERE relation='discovery_events'`).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return errors.New("temporal migration is incomplete")
	}
	if err := pool.QueryRow(ctx, `SELECT count(*)=7 AND bool_and(complete) FROM milvago_storage.temporal_backfills WHERE relation IN ('shadow_events','shadow_content','detector_health','detector_candidate_observations','events','audit','dlp_decisions')`).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return errors.New("fact storage migration is incomplete")
	}
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var safe bool
	if err = tx.QueryRow(ctx, `SELECT NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb) AND current_user=session_user FROM pg_roles WHERE rolname=current_user`).Scan(&safe); err != nil {
		return err
	}
	if !safe {
		return errors.New("partition maintenance requires the restricted migration principal")
	}
	if err = validateTemporalParent(ctx, tx); err != nil {
		return err
	}
	for _, table := range []string{"shadow_events", "shadow_content", "detector_health", "detector_candidate_observations", "events", "audit", "dlp_decisions"} {
		if err = validateFactStorageParent(ctx, tx, "public", table); err != nil {
			return err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	now = now.UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	for n := 0; n <= 7; n++ {
		if err = prepareTemporalDay(ctx, pool, day.AddDate(0, 0, n)); err != nil {
			return err
		}
		for _, table := range []string{"shadow_events", "shadow_content", "detector_health", "detector_candidate_observations", "events", "dlp_decisions"} {
			if err = prepareFactStorageDay(ctx, pool, table, day.AddDate(0, 0, n)); err != nil {
				return err
			}
		}
	}
	if err = prepareDiscoveryObservationDaysAt(ctx, pool, now); err != nil {
		return err
	}
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	for offset := 0; offset <= 3; offset++ {
		if err = prepareFactStorageDay(ctx, pool, "audit", month.AddDate(0, offset, 0)); err != nil {
			return err
		}
	}
	return nil
}

// partitionHorizonDays returns the longest retention of any organization: older
// events are acknowledged without being stored, so they never need a partition.
func partitionHorizonDays(ctx context.Context, pool *pgxpool.Pool) (int, error) {
	tx, err := beginDatabaseTx(ctx, pool)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `SELECT id::text FROM public.organizations ORDER BY id`)
	if err != nil {
		return 0, err
	}
	organizations, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, err
	}
	horizon := 1
	for _, org := range organizations {
		var days int
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, org); err != nil {
			return 0, err
		}
		if err = tx.QueryRow(ctx, `SELECT coalesce(max(retention_days),1) FROM public.settings WHERE organization_id=$1`, org).Scan(&days); err != nil {
			return 0, err
		}
		horizon = max(horizon, days)
	}
	return min(horizon, maxDataRetentionDays), tx.Commit(ctx)
}

// prepareRetainedPartitions adds the past days a longer retention makes writable
// again. Until then ingestion answers storage_not_ready and devices retry. Recent
// days come first, and the next pass resumes a long increase.
func prepareRetainedPartitions(ctx context.Context, pool *pgxpool.Pool, today time.Time) error {
	horizon, err := partitionHorizonDays(ctx, pool)
	if err != nil {
		return err
	}
	rows, err := pool.Query(ctx, `SELECT t.name,d.day FROM generate_series(1,$2::int) n(i)
 CROSS JOIN LATERAL (SELECT ($1::timestamptz AT TIME ZONE 'UTC')::date-n.i AS day) d
 CROSS JOIN unnest(ARRAY['shadow_events','shadow_content','events','dlp_decisions']) t(name)
 WHERE to_regclass('milvago_storage.'||t.name||'_d'||to_char(d.day,'YYYYMMDD')) IS NULL ORDER BY n.i,t.name`, today, horizon)
	if err != nil {
		return err
	}
	type missing struct {
		table string
		day   time.Time
	}
	days, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (missing, error) {
		var out missing
		err := row.Scan(&out.table, &out.day)
		return out, err
	})
	if err != nil {
		return err
	}
	until := time.Now().Add(10 * time.Second)
	for _, item := range days {
		if time.Now().After(until) {
			return nil
		}
		if err = prepareFactStorageDay(ctx, pool, item.table, item.day); err != nil {
			return err
		}
	}
	return nil
}
