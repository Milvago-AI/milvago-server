package app

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func loadHealthMaintenanceConfig() (Config, error) {
	if env("EDITION", Edition) != Edition {
		return Config{}, errors.New("EDITION does not match the compiled server composition")
	}
	dsn := os.Getenv("HEALTH_MAINTENANCE_DATABASE_URL")
	if dsn == "" {
		return Config{}, errors.New("HEALTH_MAINTENANCE_DATABASE_URL is required")
	}
	return Config{Role: RoleHealthMaintenance, MigrationURL: dsn}, nil
}

// This dedicated storage process has one owner connection, no listener and no
// identity/session/content keys. It never performs DDL or initializes missing data.
func RunHealthMaintenance(ctx context.Context, c Config, log *slog.Logger) error {
	if c.ProcessRole() != RoleHealthMaintenance || c.MigrationURL == "" || c.DatabaseURL != "" || c.Listen != "" || c.Issuer != "" || c.ClientSecret != "" || c.SessionCipher != nil || len(c.ContentKeys) != 0 || len(c.SigningKey) != 0 {
		return errors.New("invalid keyless health maintenance configuration")
	}
	if log == nil {
		log = slog.Default()
	}
	cfg, err := pgxpool.ParseConfig(c.MigrationURL)
	if err != nil || cfg.MinConns > 1 {
		return errors.New("invalid health maintenance database configuration")
	}
	cfg.MaxConns, cfg.MinConns = 1, 0
	cfg.ConnConfig.RuntimeParams["application_name"] = "milvago-health-maintenance"
	// Preserve an operator's stricter DSN limits. Each storage transaction also
	// applies its existing least(operator, product) server-side limits.
	for name, limit := range map[string]string{"statement_timeout": "5s", "lock_timeout": "500ms", "idle_in_transaction_session_timeout": "10s"} {
		if cfg.ConnConfig.RuntimeParams[name] == "" {
			cfg.ConnConfig.RuntimeParams[name] = limit
		}
	}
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
		return errors.New("could not initialize health maintenance connection")
	}
	defer pool.Close()
	startup, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var safe bool
	if err = pool.QueryRow(startup, `SELECT current_user=session_user AND NOT(rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
 AND NOT pg_is_in_recovery() AND NOT current_setting('transaction_read_only')::boolean
 AND EXISTS(SELECT 1 FROM pg_class WHERE oid=to_regclass('public.detector_health') AND relowner=current_user::regrole)
 FROM pg_roles WHERE rolname=current_user`).Scan(&safe); err != nil || !safe {
		if ctx.Err() != nil {
			return nil
		}
		return errors.New("health maintenance requires its restricted storage owner")
	}
	for {
		ready, err := healthMaintenanceStorageReady(startup, pool)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("health maintenance storage could not be verified")
		}
		if ready {
			break
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-startup.Done():
			timer.Stop()
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("health maintenance storage migration is not ready")
		case <-timer.C:
		}
	}
	cancel()
	return runHealthMaintenanceLoop(ctx, pool, log)
}

func healthMaintenanceStorageReady(ctx context.Context, pool *pgxpool.Pool) (bool, error) {
	var ready bool
	err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.schema_migrations WHERE version=$1)
 AND EXISTS(SELECT 1 FROM pg_class WHERE oid=to_regclass('public.detector_health')
 AND relowner=current_user::regrole AND relpersistence='p' AND relkind='p' AND relrowsecurity AND relforcerowsecurity)
 AND (`+healthAggregateCatalogReadySQL+`)`, runtimeSchemaVersion).Scan(&ready)
	return ready, err
}

func runHealthMaintenanceLoop(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger) error {
	lastWarning := time.Time{}
	for ctx.Err() == nil {
		progress := false
		for stage := 0; stage < healthMaintenanceStages && ctx.Err() == nil; stage++ {
			after := ""
			for ctx.Err() == nil {
				page, cancel := context.WithTimeout(ctx, 6*time.Second)
				query := `SELECT id::text FROM public.organizations ORDER BY id LIMIT 128`
				var args []any
				if after != "" {
					query = `SELECT id::text FROM public.organizations WHERE id>$1::uuid ORDER BY id LIMIT 128`
					args = []any{after}
				}
				rows, err := pool.Query(page, query, args...)
				var orgs []string
				if err == nil {
					orgs, err = pgx.CollectRows(rows, pgx.RowTo[string])
				}
				cancel()
				if err == nil {
					for _, org := range orgs {
						work, stop := context.WithTimeout(ctx, 8*time.Second)
						var changed bool
						var workErr error
						if stage == 0 && after == "" && len(orgs) == 1 {
							// A complete one-organization page needs no inter-tenant
							// scheduling. Keep ordinary fairness for larger instances.
							changed, workErr = processHealthProjectionBurst(work, pool, org, 8)
						} else {
							changed, workErr = processHealthMaintenanceStage(work, pool, org, stage)
						}
						stop()
						progress = progress || changed
						if workErr != nil {
							err = workErr
						}
						if ctx.Err() != nil {
							return nil
						}
					}
				}
				if err != nil && ctx.Err() == nil && time.Since(lastWarning) >= 30*time.Second {
					log.Warn("health maintenance deferred; durable reports will be retried")
					lastWarning = time.Now()
				}
				if len(orgs) < 128 {
					break
				}
				after = orgs[len(orgs)-1]
			}
		}
		// Only an entirely idle sweep waits. A busy publisher does not pay four
		// extra per-stage sleeps, which would cap throughput under steady ingestion.
		if !progress {
			timer := time.NewTimer(50 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
		}
	}
	return nil
}
