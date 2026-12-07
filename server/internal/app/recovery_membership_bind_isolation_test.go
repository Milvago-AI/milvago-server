package app

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecoveryMembershipBindConfigLoadsOnlyDedicatedConnection(t *testing.T) {
	t.Setenv("EDITION", Edition)
	t.Setenv("MILVAGO_ROLE", "recovery-membership-bind")
	dsn := "postgres://synthetic-owner@127.0.0.1/synthetic"
	t.Setenv("RECOVERY_MEMBERSHIP_BIND_DATABASE_URL", dsn)
	t.Setenv("RECOVERY_MEMBERSHIP_BIND_DATABASE_URL_FILE", "")
	for _, name := range []string{"DATABASE_URL", "MIGRATION_DATABASE_URL", "OIDC_ISSUER", "OIDC_INTERNAL_URL", "OIDC_CLIENT_SECRET", "OIDC_ADMIN_CLIENT_SECRET", "OIDC_PROVISIONER_CLIENT_SECRET",
		"SESSION_KEY", "CONTENT_KEYS", "POLICY_SIGNING_KEY", "METRICS_TOKEN", "MILVAGO_SETUP_TOKEN", "MILVAGO_PUBLISHER_CREDENTIAL", "LISTEN_ADDR", "RECOVERY_JOURNAL_SIGNING_SEED_FILE"} {
		t.Setenv(name, "invalid-unrelated-authority")
	}
	c, err := LoadConfig()
	if err != nil || c.ProcessRole() != "recovery-membership-bind" || c.MigrationURL != dsn || c.ServesAPI() || c.RunsMigrations() || c.DatabaseURL != "" || c.Listen != "" ||
		c.Issuer != "" || c.InternalOIDC != "" || c.ClientSecret != "" || c.AdminClientSecret != "" || c.ProvisionerClientSecret != "" || c.SessionCipher != nil ||
		len(c.ContentKeys) != 0 || len(c.SigningKey) != 0 || len(c.SetupTokenHash) != 0 || c.PublisherCredential != "" || c.MetricsToken != "" || c.DemoMCPKey != "" {
		t.Fatal("membership binding loaded API, identity or signing authority", err)
	}
	if err := validateProcessRole(c.ProcessRole()); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryMembershipBindConfigRejectsMissingAmbiguousAndForeignEdition(t *testing.T) {
	t.Setenv("MILVAGO_ROLE", "recovery-membership-bind")
	t.Setenv("MIGRATION_DATABASE_URL", "postgres://synthetic-fallback-owner@127.0.0.1/synthetic")
	for _, scenario := range []string{"missing", "ambiguous", "edition"} {
		t.Run(scenario, func(t *testing.T) {
			t.Setenv("EDITION", Edition)
			t.Setenv("RECOVERY_MEMBERSHIP_BIND_DATABASE_URL", "postgres://synthetic-owner@127.0.0.1/synthetic")
			t.Setenv("RECOVERY_MEMBERSHIP_BIND_DATABASE_URL_FILE", "")
			switch scenario {
			case "missing":
				t.Setenv("RECOVERY_MEMBERSHIP_BIND_DATABASE_URL", "")
			case "ambiguous":
				t.Setenv("RECOVERY_MEMBERSHIP_BIND_DATABASE_URL_FILE", "not-present-not-needed")
			case "edition":
				t.Setenv("EDITION", "different-composition")
			}
			if _, err := LoadConfig(); err == nil {
				t.Fatal("private membership binding connection fell back or accepted ambiguity")
			}
		})
	}
}

func TestRecoveryMembershipBindRuntimeRejectsAPIConfigurationAndMixedAuthority(t *testing.T) {
	api := Config{Role: RoleAPI, DatabaseURL: "postgres://synthetic-api@127.0.0.1/synthetic", Listen: ":0", Issuer: "https://synthetic.invalid", ClientSecret: "synthetic-api-authority"}
	for _, scenario := range []string{"api_configuration", "mixed_authority"} {
		t.Run(scenario, func(t *testing.T) {
			c := api
			if scenario == "mixed_authority" {
				c.Role = "recovery-membership-bind"
				c.MigrationURL = "postgres://synthetic-owner@127.0.0.1/synthetic"
			}
			err := RunRecoveryMembershipBind(context.Background(), c, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err == nil || err.Error() != "invalid isolated membership binding configuration" {
				t.Fatal("unrelated authority reached key loading or database connection", err)
			}
		})
	}
}

func recoveryMembershipBindEnvironmentValue(environment []string, name, value string) []string {
	result := make([]string, 0, len(environment)+1)
	for _, entry := range environment {
		if !strings.HasPrefix(entry, name+"=") {
			result = append(result, entry)
		}
	}
	return append(result, name+"="+value)
}

func TestRecoveryMembershipBindCLIRejectsMissingPrivateConnectionAndUnsafeInputs(t *testing.T) {
	binary := recoveryMembershipBindTestBinary(t)
	digest := recoveryMembershipBindBinaryDigest(t, binary)
	t.Logf("MEMBERSHIP-BIND-CLI-SHA256 %s", digest)
	p, store, journal := newRecoveryMembershipBootstrapFixture(t)
	base := recoveryMembershipBindFixtureEnvironment(t, p, store, journal)
	base = recoveryMembershipBindEnvironmentValue(base, "MIGRATION_DATABASE_URL", p.admin.Config().ConnString())
	directory := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	runtimeDSN := write("synthetic-runtime-dsn", []byte(p.a.db.Config().ConnString()))
	image := write("synthetic-image-in-key-ring", []byte("\x89PNG\r\n\x1a\nsynthetic"))
	canary := "synthetic-binding-private-canary"
	for _, scenario := range []string{"missing_private_connection", "runtime_principal", "organization_as_image", "missing_encryption_key", "binary_in_key_ring", "invalid_private_dsn"} {
		t.Run(scenario, func(t *testing.T) {
			environment := append([]string(nil), base...)
			set := func(name, value string) {
				environment = recoveryMembershipBindEnvironmentValue(environment, name, value)
			}
			switch scenario {
			case "missing_private_connection":
				set("RECOVERY_MEMBERSHIP_BIND_DATABASE_URL_FILE", "")
			case "runtime_principal":
				set("RECOVERY_MEMBERSHIP_BIND_DATABASE_URL_FILE", runtimeDSN)
			case "organization_as_image":
				set("RECOVERY_MEMBERSHIP_ORGANIZATION_ID", "image/png")
			case "missing_encryption_key":
				set("RECOVERY_JOURNAL_ENCRYPTION_KEY_ID", strings.Repeat("a", 32))
			case "binary_in_key_ring":
				set("RECOVERY_JOURNAL_ENCRYPTION_KEYS_FILE", image)
			case "invalid_private_dsn":
				set("RECOVERY_MEMBERSHIP_BIND_DATABASE_URL_FILE", "")
				set("RECOVERY_MEMBERSHIP_BIND_DATABASE_URL", "not-a-dsn/"+canary)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, binary)
			command.Env = environment
			output, err := command.CombinedOutput()
			if err == nil || ctx.Err() != nil || len(output) > 65536 || bytes.Contains(output, []byte(canary)) || bytes.Contains(output, []byte("Membership profile binding completed")) || bytes.Contains(output, []byte("Milvago listening")) {
				t.Fatal("unsafe CLI input succeeded, timed out, disclosed a secret or started traffic", err, string(output))
			}
		})
	}
	if recoveryMembershipBindBinaryDigest(t, binary) != digest {
		t.Fatal("native CLI binary changed during negative checks")
	}
	tx, err := store.begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var count int
	var fenced bool
	if err := tx.QueryRow(context.Background(), `SELECT blocked AND identity_verified_at IS NULL AND head IS NULL,
 (SELECT count(*) FROM public.recovery_journal_intents) FROM public.recovery_journal_checkpoint WHERE singleton`).Scan(&fenced, &count); err != nil || !fenced || count != 0 {
		t.Fatal("unsafe CLI invocation mutated recovery authority", fenced, count, err)
	}
}
