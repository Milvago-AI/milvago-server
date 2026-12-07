package app

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This role opens no listener and loads no identity, session or content keys.
// Replicas share only durable work; claims and publication remain transactional.
func RunReadmodelProjector(ctx context.Context, c Config, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}
	if c.ProjectorConnections < 2 || c.ProjectorConnections > 4 || c.ProjectorRole == "" || c.DatabaseURL == "" {
		return errors.New("invalid projection worker configuration")
	}
	cfg, err := pgxpool.ParseConfig(c.DatabaseURL)
	if err != nil {
		return errors.New("invalid projection database configuration")
	}
	// Reserve one connection for current snapshots. Historical coverage and
	// repair can wait independently without consuming the cache's freshness.
	cfg.MaxConns, cfg.MinConns = int32(c.ProjectorConnections-1), 0
	if c.ProjectorConnections == 4 {
		// Reserve two work connections for conversation and presence publication.
		// The general work pool keeps one and the snapshot pool keeps one.
		cfg.MaxConns = 1
	}
	cfg.ConnConfig.RuntimeParams["application_name"] = "milvago-projections"
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "5s"
	cfg.ConnConfig.RuntimeParams["lock_timeout"] = "500ms"
	cfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = "10s"
	cfg.ConnConfig.RuntimeParams["timezone"] = "UTC"
	installDatabaseDurabilityGuard(cfg.ConnConfig)
	pool, err := openRecoveryOperationalPool(ctx, c, cfg)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, errRecoveryBootProof) {
			return errRecoveryBootProof
		}
		return errors.New("could not initialize the projection connection pool")
	}
	defer pool.Close()
	startup, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var safe bool
	err = pool.QueryRow(startup, `SELECT current_user=$1 AND current_user=session_user AND NOT (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
 AND rolconnlimit BETWEEN 2 AND 4 AND NOT EXISTS(SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
 FROM pg_roles WHERE rolname=current_user`, c.ProjectorRole).Scan(&safe)
	if err != nil || !safe {
		if ctx.Err() != nil {
			return nil
		}
		return errors.New("projection database principal or migrated storage is not ready")
	}
	for {
		var ready bool
		err = pool.QueryRow(startup, `SELECT public.readmodel_projector_ready($1)`, runtimeSchemaVersion).Scan(&ready)
		if err == nil && ready {
			break
		}
		var pgErr *pgconn.PgError
		if err != nil && (!errors.As(err, &pgErr) || pgErr.Code != "42883") {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("projection storage readiness could not be verified")
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-startup.Done():
			timer.Stop()
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("projection storage migration is not ready")
		case <-timer.C:
		}
	}
	cancel()
	cacheConfig := cfg.Copy()
	cacheConfig.MaxConns, cacheConfig.MinConns = 1, 0
	cacheConfig.ConnConfig.RuntimeParams["application_name"] = "milvago-projection-cache"
	cachePool, err := pgxpool.NewWithConfig(ctx, cacheConfig)
	if err != nil {
		return errors.New("could not initialize the projection cache connection")
	}
	defer cachePool.Close()
	shadowPool := pool
	if c.ProjectorConnections == 4 {
		// Copy the recovery and durability hooks already installed on cfg.
		shadowConfig := cfg.Copy()
		shadowConfig.MaxConns = 2
		shadowPool, err = pgxpool.NewWithConfig(ctx, shadowConfig)
		if err != nil {
			return errors.New("could not initialize the shadow projection connections")
		}
		defer shadowPool.Close()
	}
	var tasks sync.WaitGroup
	for _, maintenance := range []bool{false, true} {
		tasks.Add(1)
		go func(maintenance bool) {
			defer tasks.Done()
			runLegacyOverviewLoops(ctx, pool, log, maintenance)
		}(maintenance)
	}
	for _, maintenance := range []bool{false, true} {
		tasks.Add(1)
		go func(maintenance bool) { defer tasks.Done(); runShadowOverviewLoops(ctx, pool, log, maintenance) }(maintenance)
	}
	if c.ProjectorConnections == 4 {
		// The extra consumer shares the existing work pool and claims distinct
		// markers through the same transaction boundaries.
		tasks.Go(func() { runShadowOverviewLoops(ctx, pool, log, false) })
	}
	for _, maintenance := range []bool{false, true} {
		tasks.Add(1)
		go func(maintenance bool) { defer tasks.Done(); runDiscoveryCurrentLoops(ctx, pool, log, maintenance) }(maintenance)
	}
	for _, maintenance := range []bool{false, true} {
		tasks.Add(1)
		go func(maintenance bool) { defer tasks.Done(); runContentEnvelopeLoops(ctx, pool, log, maintenance) }(maintenance)
	}
	for range min(2, c.ProjectorConnections-1) {
		tasks.Add(1)
		go func() {
			defer tasks.Done()
			runProjectionLoop(ctx, shadowPool, log, 50*time.Millisecond, func(work context.Context, org string) (bool, error) {
				pass, err := processRuntimeReadmodelBatch(work, shadowPool, org)
				return pass.Claimed > 0, err
			})
		}()
	}
	tasks.Add(1)
	go func() {
		defer tasks.Done()
		runProjectionLoop(ctx, pool, log, 100*time.Millisecond, func(work context.Context, org string) (bool, error) {
			refreshed, err := enqueuePresenceRefreshBatch(work, pool, org, 500)
			return refreshed > 0, err
		})
	}()
	tasks.Add(1)
	go func() {
		defer tasks.Done()
		backfills := readmodelBackfillPacer{}
		runProjectionLoop(ctx, pool, log, 100*time.Millisecond, func(work context.Context, org string) (bool, error) {
			if !backfills.allow(org, time.Now()) {
				return false, nil
			}
			return processRuntimeConversationBackfill(work, pool, org)
		})
	}()
	tasks.Add(1)
	go func() {
		defer tasks.Done()
		snapshots := readmodelBackfillPacer{}
		runProjectionLoop(ctx, cachePool, log, 100*time.Millisecond, func(work context.Context, org string) (bool, error) {
			if !snapshots.allow(org, time.Now()) {
				return false, nil
			}
			return refreshCurrentPresenceSnapshot(work, cachePool, org)
		})
	}()
	tasks.Wait()
	return nil
}

func nextConversationBackfillDay(ctx context.Context, pool *pgxpool.Pool, org string) (time.Time, error) {
	var day time.Time
	tx, err := tenantTx(ctx, pool, org)
	if err != nil {
		return day, err
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return day, err
	}
	// Correlation resolution has always used all retained source history,
	// independently of the displayed period and current business retention.
	err = tx.QueryRow(ctx, `SELECT d.bucket_day FROM generate_series(-1,$2::integer) n(i)
 CROSS JOIN LATERAL (SELECT ((date_trunc('day',statement_timestamp() AT TIME ZONE 'UTC')-n.i*interval '24 hours') AT TIME ZONE 'UTC') AS bucket_day) d
 WHERE NOT EXISTS(SELECT 1 FROM public.readmodel_backfills b WHERE b.organization_id=$1 AND b.model='conversation_corr_v1'
 AND b.day=(d.bucket_day AT TIME ZONE 'UTC')::date AND b.completed AND b.enumeration='device_hours_routes_v1')
 ORDER BY d.bucket_day DESC LIMIT 1`, org, maxDataRetentionDays).Scan(&day)
	return day, err
}

func certifyConversationCoverage(ctx context.Context, pool *pgxpool.Pool, org string) error {
	tx, err := tenantTx(ctx, pool, org)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return err
	}
	if err = sharedBarrier(ctx, tx, org, true); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SELECT public.certify_conversation_coverage($1)`, org); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func nextPresenceBackfillDay(ctx context.Context, pool *pgxpool.Pool, org string) (time.Time, error) {
	var day time.Time
	tx, err := tenantTx(ctx, pool, org)
	if err != nil {
		return day, err
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return day, err
	}
	// Leave older coverage untouched: increasing retention must still discover
	// retained facts in newly eligible days rather than trust a false empty mark.
	err = tx.QueryRow(ctx, `SELECT d.bucket_day FROM public.settings s
 CROSS JOIN LATERAL generate_series(0,least(s.retention_days,$2::integer)) n(i)
 CROSS JOIN LATERAL (SELECT ((date_trunc('day',statement_timestamp() AT TIME ZONE 'UTC')-n.i*interval '24 hours') AT TIME ZONE 'UTC') AS bucket_day) d
 WHERE s.organization_id=$1 AND NOT EXISTS(SELECT 1 FROM public.readmodel_backfills b WHERE b.organization_id=$1 AND b.model='presence_v2'
 AND b.day=(d.bucket_day AT TIME ZONE 'UTC')::date AND b.completed) ORDER BY d.bucket_day DESC LIMIT 1`, org, maxDataRetentionDays).Scan(&day)
	return day, err
}

// Page tenant identifiers without caching authority or secrets. Each callback
// reloads current scope/policy inside its own bounded transaction.
func runProjectionLoop(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger, idle time.Duration, process func(context.Context, string) (bool, error)) {
	after := ""
	lastWarning := time.Time{}
	for ctx.Err() == nil {
		pass, cancel := context.WithTimeout(ctx, 8*time.Second)
		query := `SELECT id::text FROM public.organizations ORDER BY id LIMIT 128`
		var args []any
		if after != "" {
			query = `SELECT id::text FROM public.organizations WHERE id>$1::uuid ORDER BY id LIMIT 128`
			args = []any{after}
		}
		rows, err := pool.Query(pass, query, args...)
		var orgs []string
		if err == nil {
			orgs, err = pgx.CollectRows(rows, pgx.RowTo[string])
		}
		cancel()
		progress := false
		if err == nil {
			for _, org := range orgs {
				work, stop := context.WithTimeout(ctx, 8*time.Second)
				changed, workErr := process(work, org)
				stop()
				progress = progress || changed
				if workErr != nil {
					err = workErr
				}
				if ctx.Err() != nil {
					return
				}
			}
		}
		if len(orgs) == 128 {
			after = orgs[len(orgs)-1]
		} else {
			after = ""
		}
		if err != nil && ctx.Err() == nil && time.Since(lastWarning) >= 30*time.Second {
			// SQL errors may contain source values or credentials. Only a fixed
			// operational message leaves this minimal process.
			log.Warn("projection work deferred; durable markers will be retried")
			lastWarning = time.Now()
		}
		if !progress || err != nil {
			timer := time.NewTimer(idle)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}
}
