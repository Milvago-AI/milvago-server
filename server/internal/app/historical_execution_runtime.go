package app

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const RoleHistoricalWorker = "historical-worker"

func loadHistoricalWorkerConfig() (Config, error) {
	if env("EDITION", Edition) != Edition {
		return Config{}, errors.New("historical worker edition mismatch")
	}
	dsn, err := recoveryJournalDatabaseURL("HISTORICAL_WORKER_DATABASE_URL")
	if err != nil || dsn == "" || os.Getenv("HISTORICAL_ENCRYPTION_KEYS_FILE") == "" {
		return Config{}, errors.New("dedicated historical worker database and key file are required")
	}
	var events bool
	switch os.Getenv("HISTORICAL_WORKER_EVENTS") {
	case "", "false", "0":
	case "true", "1":
		events = true
	default:
		return Config{}, errors.New("invalid historical worker events option")
	}
	health, err := historicalHealthOption()
	if err != nil {
		return Config{}, err
	}
	dlp, err := historicalDLPOption()
	if err != nil {
		return Config{}, err
	}
	discovery, err := historicalDiscoveryOption()
	if err != nil {
		return Config{}, err
	}
	inventory, err := historicalInventoryOption()
	if err != nil {
		return Config{}, err
	}
	conversations, err := historicalConversationsOption()
	if err != nil {
		return Config{}, err
	}
	return Config{HistoricalConversations: conversations, HistoricalInventory: inventory, Role: RoleHistoricalWorker, MigrationURL: dsn, HistoricalEvents: events, HistoricalHealth: health, HistoricalDLP: dlp, HistoricalDiscovery: discovery}, nil
}

func historicalExecutorReady(ctx context.Context, store *historicalJobStore, families historicalFamilies) (string, error) {
	tx, err := store.begin(ctx, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		return "", err
	}
	defer rollbackReadmodelWork(tx)
	var role string
	if err = tx.QueryRow(ctx, `SELECT api_role FROM public.historical_budget WHERE singleton`).Scan(&role); err != nil || role == "" {
		return "", errHistoricalArtifactEvidence
	}
	if err = requireHistoricalAuthorityReady(ctx, tx, role); err != nil {
		return "", err
	}
	if err = requireHistoricalAuditSource(ctx, tx, role); err != nil {
		return "", err
	}
	if families.events || families.conversations {
		if err = requireHistoricalEventSource(ctx, tx, role); err != nil {
			return "", err
		}
	}
	if families.health {
		if err = requireHistoricalHealthSourceEntry(ctx, tx, role); err != nil {
			return "", err
		}
	}
	if families.dlp {
		if err = requireHistoricalDLPSourceEntry(ctx, tx, role); err != nil {
			return "", err
		}
	}
	if families.discovery {
		if err = requireHistoricalDiscoverySourceEntry(ctx, tx, role); err != nil {
			return "", err
		}
	}
	if families.inventory {
		if err = requireHistoricalInventorySourceEntry(ctx, tx, role); err != nil {
			return "", err
		}
	}
	if families.conversations {
		if err = requireHistoricalConversations(ctx, tx, role); err != nil {
			return "", err
		}
	}
	if families.health || families.dlp || families.discovery || families.inventory || families.conversations {
		if err = requireHistoricalEventRetention(ctx, tx, role); err != nil {
			return "", err
		}
	}
	return role, nil
}

// Dedicated background process: no HTTP listener, identity provider, session or
// source-content master. It opens existing storage only. Producer activation must
// validate purpose separation against its own roots; this process mounts only the
// dedicated history ring, including roots retained for accepted24hour jobs.
func RunHistoricalWorker(ctx context.Context, config Config, logger *slog.Logger) error {
	if config.ProcessRole() != RoleHistoricalWorker || config.MigrationURL == "" || config.DatabaseURL != "" || config.Listen != "" ||
		config.Issuer != "" || config.ClientSecret != "" || config.SessionCipher != nil || len(config.ContentKeys) != 0 || len(config.SigningKey) != 0 {
		return errors.New("invalid isolated historical worker configuration")
	}
	keys, err := loadHistoricalKeyRing()
	if err != nil {
		return errors.New("historical worker encryption keys are unavailable")
	}
	defer keys.close()
	cfg, err := pgxpool.ParseConfig(config.MigrationURL)
	if err != nil {
		return errors.New("invalid historical worker database configuration")
	}
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 1, 0, 0
	if cfg.ConnConfig.ConnectTimeout == 0 || cfg.ConnConfig.ConnectTimeout > 5*time.Second {
		cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	}
	cfg.ConnConfig.RuntimeParams["application_name"] = "milvago-historical-worker"
	for name, limit := range map[string]string{"statement_timeout": "5s", "lock_timeout": "500ms", "idle_in_transaction_session_timeout": "10s"} {
		if cfg.ConnConfig.RuntimeParams[name] == "" {
			cfg.ConnConfig.RuntimeParams[name] = limit
		}
	}
	installDatabaseDurabilityGuard(cfg.ConnConfig)
	pool, err := openRecoveryOperationalPool(ctx, config, cfg)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, errRecoveryBootProof) {
			return errRecoveryBootProof
		}
		return errors.New("could not initialize historical worker connection")
	}
	defer pool.Close()
	startup, cancel := context.WithTimeout(ctx, 6*time.Second)
	store, err := openHistoricalJobStorage(startup, pool, nil)
	if err != nil {
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		return errors.New("historical worker storage is not ready")
	}
	families := config.historicalFamilyOptions()
	role, err := historicalExecutorReady(startup, store, families)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return errors.New("historical worker authority or source is not ready")
	}
	if logger == nil {
		logger = slog.Default()
	}
	logger.Info("Historical worker ready")
	worker := &historicalExecutor{store: store, keys: keys, role: role, families: families}
	after := ""
	var lastWarning time.Time
	for ctx.Err() == nil {
		next, worked, err := worker.pass(ctx, after)
		after = next
		if ctx.Err() != nil {
			return nil
		}
		delay := 10 * time.Millisecond
		if !worked || err != nil {
			delay = time.Second
		}
		if err != nil && time.Since(lastWarning) >= 30*time.Second {
			logger.Warn("Historical work deferred; storage or authority unavailable")
			lastWarning = time.Now()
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
