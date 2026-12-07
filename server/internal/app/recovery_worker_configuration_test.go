package app

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoveryOperationalRoleConfigurationReadsProofWithoutApplicationSecrets(t *testing.T) {
	for _, role := range []string{RolePartitions, RoleProjector, RoleIdentityMaintenance, RoleHealthMaintenance, RoleHistoricalMaintenance, RoleHistoricalWorker} {
		t.Run(role, func(t *testing.T) {
			clearRuntimeConfig(t)
			t.Setenv("MILVAGO_ROLE", role)
			t.Setenv("EDITION", Edition)
			for _, name := range []string{"MIGRATION_DATABASE_URL", "PROJECTOR_DATABASE_URL", "IDENTITY_MAINTENANCE_DATABASE_URL", "HEALTH_MAINTENANCE_DATABASE_URL", "HISTORICAL_MAINTENANCE_DATABASE_URL", "HISTORICAL_WORKER_DATABASE_URL"} {
				t.Setenv(name, "postgres://synthetic-worker:synthetic-only@127.0.0.1/milvago_test")
			}
			for _, name := range []string{"SESSION_KEY", "CONTENT_KEYS", "POLICY_SIGNING_KEY", "OIDC_CLIENT_SECRET"} {
				t.Setenv(name, "deliberately-invalid-unused")
			}
			t.Setenv("HISTORICAL_ENCRYPTION_KEYS_FILE", filepath.Join(t.TempDir(), "not-read-by-config.json"))
			path := filepath.Join(t.TempDir(), "boot.json")
			proof := recoveryBootProof{Instance: strings.Repeat("1", 32), Boot: strings.Repeat("2", 32), Signing: strings.Repeat("3", 32), PublicHex: strings.Repeat("4", 64)}
			wire, err := json.Marshal(proof)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, wire, 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv(recoveryBootProofFile, path)
			config, err := LoadConfig()
			if err != nil || config.recoveryBoot == nil || *config.recoveryBoot != proof {
				t.Fatal("operational config ignored its external proof", err)
			}
			if config.ServesAPI() || config.RunsMigrations() || config.Issuer != "" || config.ClientSecret != "" || config.SessionCipher != nil || len(config.ContentKeys) != 0 || len(config.SigningKey) != 0 {
				t.Fatal("keyless worker loaded unrelated responsibilities")
			}
			if err = os.WriteFile(path, []byte("image/png"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err = LoadConfig(); !errors.Is(err, errRecoveryBootProof) {
				t.Fatal("worker silently ignored an invalid external proof", err)
			}
		})
	}
}

func TestRecoveryBootProofRemainsForbiddenForControlProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "boot.json")
	proof := recoveryBootProof{Instance: strings.Repeat("1", 32), Boot: strings.Repeat("2", 32), Signing: strings.Repeat("3", 32), PublicHex: strings.Repeat("4", 64)}
	wire, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, wire, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(recoveryBootProofFile, path)
	for _, role := range []string{RoleAll, RoleMigrate, RoleSchemaMigrate, RoleRecoveryStateMigrate, RoleRecoveryIntents, RoleRecoveryJournal, RoleRecoveryJournalMigrate, RoleRecoveryMembershipBind} {
		cfg := Config{Role: role}
		if err := loadRecoveryBootProof(&cfg); !errors.Is(err, errRecoveryBootProof) || cfg.recoveryBoot != nil {
			t.Fatal("control process accepted an operational serving proof", role, err)
		}
	}
}
