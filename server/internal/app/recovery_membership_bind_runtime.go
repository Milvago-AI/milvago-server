package app

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const RoleRecoveryMembershipBind = "recovery-membership-bind"

func loadRecoveryMembershipBindConfig() (Config, error) {
	if env("EDITION", Edition) != Edition {
		return Config{}, errors.New("invalid membership binding edition")
	}
	dsn, err := recoveryJournalDatabaseURL("RECOVERY_MEMBERSHIP_BIND_DATABASE_URL")
	if err != nil || dsn == "" {
		return Config{}, errors.New("dedicated membership binding database is required")
	}
	return Config{Role: RoleRecoveryMembershipBind, MigrationURL: dsn}, nil
}

// This is an offline installation/recovery phase. Its caller fences serving
// processes; successful profile binding never attests current human authority
// or authorizes opening traffic. No API or identity-provider secrets are loaded.
func RunRecoveryMembershipBind(ctx context.Context, c Config, logger *slog.Logger) error {
	if c.ProcessRole() != RoleRecoveryMembershipBind || c.MigrationURL == "" || c.DatabaseURL != "" || c.Listen != "" || c.Issuer != "" ||
		c.InternalOIDC != "" || c.ClientSecret != "" || c.AdminClientSecret != "" || c.ProvisionerClientSecret != "" || c.SessionCipher != nil ||
		len(c.ContentKeys) != 0 || len(c.SigningKey) != 0 || len(c.SetupTokenHash) != 0 || c.PublisherCredential != "" || c.MetricsToken != "" || c.DemoMCPKey != "" {
		return errors.New("invalid isolated membership binding configuration")
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	instance, signingKey := os.Getenv("RECOVERY_JOURNAL_INSTANCE"), os.Getenv("RECOVERY_JOURNAL_SIGNING_KEY_ID")
	encryptionKey, organization := os.Getenv("RECOVERY_JOURNAL_ENCRYPTION_KEY_ID"), os.Getenv("RECOVERY_MEMBERSHIP_ORGANIZATION_ID")
	if !recoveryJournalHex(instance, 32) || !recoveryJournalHex(signingKey, 32) || !recoveryJournalHex(encryptionKey, 32) || !recoveryJournalUUID(organization) {
		return errors.New("membership binding identifiers are invalid")
	}
	public, err := loadRecoveryJournalPublicKeys()
	if err != nil {
		return errors.New("membership binding public signing keys are invalid")
	}
	keys, err := loadRecoveryJournalEncryptionKeys()
	if err != nil {
		return errors.New("membership binding encryption keys are invalid")
	}
	defer func() {
		for _, key := range keys {
			clear(key)
		}
	}()
	if len(keys[encryptionKey]) != 32 {
		return errors.New("membership binding active encryption key is missing")
	}
	pair, roots, err := loadRecoveryJournalTLS("RECOVERY_JOURNAL_CLIENT_CERT_FILE", "RECOVERY_JOURNAL_CLIENT_KEY_FILE", "RECOVERY_JOURNAL_SERVER_CA_FILE")
	if err != nil {
		return errors.New("membership binding TLS configuration is invalid")
	}
	client, err := newRecoveryJournalClient(os.Getenv("RECOVERY_JOURNAL_ENDPOINT"), instance, signingKey, public, pair, roots)
	if err != nil {
		return errors.New("membership binding journal configuration is invalid")
	}
	defer client.http.CloseIdleConnections()
	cfg, err := pgxpool.ParseConfig(c.MigrationURL)
	if err != nil {
		return errors.New("membership binding database configuration is invalid")
	}
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 1, 0, 0
	if cfg.ConnConfig.ConnectTimeout == 0 || cfg.ConnConfig.ConnectTimeout > 5*time.Second {
		cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	}
	cfg.ConnConfig.RuntimeParams["application_name"] = "milvago-membership-bind"
	for name, limit := range map[string]string{"statement_timeout": "5s", "lock_timeout": "500ms", "idle_in_transaction_session_timeout": "10s"} {
		if cfg.ConnConfig.RuntimeParams[name] == "" {
			cfg.ConnConfig.RuntimeParams[name] = limit
		}
	}
	installDatabaseDurabilityGuard(cfg.ConnConfig)
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return errors.New("could not initialize membership binding connection")
	}
	defer pool.Close()
	store := &recoveryJournalIntentStore{pool: pool, instance: instance, keyID: encryptionKey, decryptionKeys: keys, client: client}
	receipt, err := store.bindMembershipProfile(ctx, organization)
	if err != nil || receipt.Sequence == 0 || receipt.Envelope.Kind != "membership_profile" {
		return errors.New("membership profile binding is not verified")
	}
	if logger == nil {
		logger = slog.Default()
	}
	logger.Info("Membership profile binding completed; replay and current identity verification remain required")
	return nil
}
