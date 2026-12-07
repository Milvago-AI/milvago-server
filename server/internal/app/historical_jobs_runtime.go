package app

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const RoleHistoricalMaintenance = "historical-maintenance"

func loadHistoricalMaintenanceConfig() (Config, error) {
	if env("EDITION", Edition) != Edition {
		return Config{}, errors.New("historical maintenance edition mismatch")
	}
	dsn, err := recoveryJournalDatabaseURL("HISTORICAL_MAINTENANCE_DATABASE_URL")
	if err != nil || dsn == "" {
		return Config{}, errors.New("dedicated historical maintenance database is required")
	}
	return Config{Role: RoleHistoricalMaintenance, MigrationURL: dsn}, nil
}

// No listener, identity provider or artifact/content/session key is needed to
// collect expired ciphertext. Storage must already exist; startup never creates
// application relations or changes configured quotas.
func RunHistoricalMaintenance(ctx context.Context, c Config, logger *slog.Logger) error {
	if c.ProcessRole() != RoleHistoricalMaintenance || c.MigrationURL == "" || c.DatabaseURL != "" || c.Listen != "" || c.Issuer != "" || c.ClientSecret != "" || c.SessionCipher != nil || len(c.ContentKeys) != 0 || len(c.SigningKey) != 0 {
		return errors.New("invalid keyless historical maintenance configuration")
	}
	cfg, err := pgxpool.ParseConfig(c.MigrationURL)
	if err != nil {
		return errors.New("invalid historical maintenance database configuration")
	}
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 1, 0, 0
	if cfg.ConnConfig.ConnectTimeout == 0 || cfg.ConnConfig.ConnectTimeout > 5*time.Second {
		cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	}
	cfg.ConnConfig.RuntimeParams["application_name"] = "milvago-historical-maintenance"
	for name, limit := range map[string]string{"statement_timeout": "5s", "lock_timeout": "500ms", "idle_in_transaction_session_timeout": "10s"} {
		if cfg.ConnConfig.RuntimeParams[name] == "" {
			cfg.ConnConfig.RuntimeParams[name] = limit
		}
	}
	installDatabaseDurabilityGuard(cfg.ConnConfig)
	pool, err := openRecoveryOperationalPool(ctx, c, cfg)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, errRecoveryBootProof) {
			return errRecoveryBootProof
		}
		return errors.New("could not initialize historical maintenance connection")
	}
	defer pool.Close()
	store, err := openHistoricalJobStorage(ctx, pool, nil)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return errors.New("historical maintenance storage is not ready")
	}
	if logger == nil {
		logger = slog.Default()
	}
	logger.Info("Historical maintenance ready")
	return runHistoricalMaintenance(ctx, store, logger)
}

func runHistoricalMaintenance(ctx context.Context, store *historicalJobStore, logger *slog.Logger) error {
	after := ""
	var lastWarning time.Time
	for ctx.Err() == nil {
		next, worked, err := historicalMaintenancePass(ctx, store, after)
		after = next
		if ctx.Err() != nil {
			return nil
		}
		delay := 250 * time.Millisecond
		if !worked {
			delay = time.Second
		}
		if err != nil {
			delay = time.Second
			if time.Since(lastWarning) >= 30*time.Second {
				logger.Warn("Historical maintenance deferred; storage or lock unavailable")
				lastWarning = time.Now()
			}
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return nil
}

// Visit at most8 organizations and collect one32-page batch in each. Advancing
// past a busy organization keeps one large or contended job from starving other
// tenants. The in-memory cursor is only fairness state; SQL commits own custody.
func historicalMaintenancePass(ctx context.Context, store *historicalJobStore, after string) (next string, worked bool, resultErr error) {
	next = after
	organizations, err := store.maintenanceTenants(ctx, after)
	if err != nil {
		return next, false, err
	}
	if len(organizations) == 0 {
		return "", false, nil
	}
	if len(organizations) > 8 {
		organizations = organizations[:8]
	}
	for _, org := range organizations {
		if ctx.Err() != nil {
			return next, worked, ctx.Err()
		}
		next = org
		candidates, err := store.cleanupCandidates(ctx, org)
		if err != nil {
			resultErr = err
			continue
		}
		if len(candidates) == 0 {
			continue
		}
		candidate := candidates[0]
		if _, err = store.cleanup(ctx, org, candidate.Job, candidate.Actor, false); err != nil {
			resultErr = err
			continue
		}
		worked = true
	}
	return next, worked, resultErr
}
