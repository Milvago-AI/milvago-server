package app

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const RoleRecoveryStateMigrate = "recovery-state-migrate"

func loadRecoveryJournalStateMigrationConfig() (Config, error) {
	if env("EDITION", Edition) != Edition {
		return Config{}, errors.New("invalid recovery state edition")
	}
	dsn, err := recoveryJournalDatabaseURL("RECOVERY_STATE_MIGRATION_DATABASE_URL")
	if err != nil || dsn == "" {
		return Config{}, errors.New("dedicated recovery state migration database is required")
	}
	return Config{Role: RoleRecoveryStateMigrate, MigrationURL: dsn, RuntimeRole: env("DB_RUNTIME_ROLE", "milvago_runtime"), ProjectorRole: env("DB_PROJECTOR_ROLE", "milvago_projector")}, nil
}

// This explicit job prepares only application-local recovery state. It does not
// initialize the external journal, administer identity, or declare traffic ready.
func RunRecoveryStateMigration(ctx context.Context, c Config) error {
	if c.ProcessRole() != RoleRecoveryStateMigrate || c.MigrationURL == "" || c.DatabaseURL != "" || c.Listen != "" || c.Issuer != "" ||
		c.ClientSecret != "" || c.SessionCipher != nil || len(c.ContentKeys) != 0 || len(c.SigningKey) != 0 {
		return errors.New("invalid isolated recovery state migration")
	}
	instance := os.Getenv("RECOVERY_JOURNAL_INSTANCE")
	if !recoveryJournalHex(instance, 32) {
		return errors.New("recovery state instance is required")
	}
	cfg, err := pgxpool.ParseConfig(c.MigrationURL)
	if err != nil {
		return errors.New("invalid recovery state migration database")
	}
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 1, 0, 0
	if cfg.ConnConfig.ConnectTimeout == 0 || cfg.ConnConfig.ConnectTimeout > 5*time.Second {
		cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	}
	cfg.ConnConfig.RuntimeParams["application_name"] = "milvago-recovery-state-migrate"
	installDatabaseDurabilityGuard(cfg.ConnConfig)
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return errors.New("could not initialize recovery state migration connection")
	}
	defer pool.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	if err := initializeRecoveryJournalCheckpoint(ctx, pool, instance); err != nil {
		return errors.New("recovery checkpoint migration refused its storage contract")
	}
	var existing bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('public.recovery_journal_intents') IS NOT NULL`).Scan(&existing); err != nil {
		return errors.New("recovery intent storage could not be inspected")
	}
	if existing {
		ready, err := prepareRecoveryJournalIntentIndex(ctx, pool, instance)
		if err != nil || !ready {
			return errors.New("recovery intent online index preparation is not ready")
		}
	}
	if err := initializeRecoveryJournalIntents(ctx, pool, instance); err != nil {
		return errors.New("recovery intent migration refused its storage contract")
	}
	if err := initializeRecoveryJournalSenderPrivileges(ctx, pool); err != nil {
		return errors.New("recovery sender privilege migration refused its principal")
	}
	runtimeRole := c.RuntimeRole
	if runtimeRole == "" {
		runtimeRole = "milvago_runtime"
	}
	tx, err := beginDatabaseTx(ctx, pool)
	if err != nil {
		return errors.New("recovery producer migration could not start")
	}
	defer rollbackReadmodelWork(tx)
	// Take the global lock before producer/boot-proof schema locks. Waiting for
	// it after another protocol lock could cycle with an active boot transition.
	if _, err := tx.Exec(ctx, recoveryActivationFenceExclusive); err != nil {
		return errors.New("recovery state migration could not fence operational work")
	}
	if err := initializeRecoveryJournalProducer(ctx, tx, runtimeRole); err != nil {
		return errors.New("recovery producer migration refused its authority")
	}
	if err := initializeRecoveryBootProof(ctx, tx, runtimeRole); err != nil {
		return errors.New("recovery boot proof migration refused its authority")
	}
	projectorRole := c.ProjectorRole
	if projectorRole == "" {
		projectorRole = "milvago_projector"
	}
	if err := initializeRecoveryWorkerProof(ctx, tx, instance, runtimeRole, projectorRole); err != nil {
		return errors.New("recovery worker proof migration refused its authority")
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("recovery producer migration could not commit")
	}
	return nil
}
