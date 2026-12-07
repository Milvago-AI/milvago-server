package app

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func schemaMigrationEnvironment(t *testing.T) {
	t.Helper()
	clearRuntimeConfig(t)
	t.Setenv("MILVAGO_ROLE", RoleSchemaMigrate)
	t.Setenv("MIGRATION_DATABASE_URL", "postgres://migrator@localhost/milvago_test")
	t.Setenv("APP_URL", "https://console.example.test")
	t.Setenv("CONTENT_KEYS", "")
}

func TestSchemaMigrationLoadsNoIdentityOrProducerSecrets(t *testing.T) {
	schemaMigrationEnvironment(t)
	for _, key := range []string{"OIDC_ISSUER", "OIDC_INTERNAL_URL", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_ADMIN_CLIENT_ID", "OIDC_ADMIN_CLIENT_SECRET", "OIDC_PROVISIONER_CLIENT_SECRET", "CONTENT_KEYS", "SESSION_KEY", "POLICY_SIGNING_KEY", "MILVAGO_SETUP_TOKEN", "MILVAGO_PUBLISHER_URL", "MILVAGO_PUBLISHER_CREDENTIAL", "MILVAGO_PUBLISHER_PUBLIC_KEY", "MILVAGO_UPDATE_PUBLIC_KEY", "LISTEN_ADDR", "STATIC_DIR"} {
		t.Setenv(key, "image/png:irrelevant-synthetic-marker")
	}
	c, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if c.ServesAPI() || !c.RunsMigrations() || c.ProcessRole() != RoleSchemaMigrate {
		t.Fatal("schema job responsibilities differ from its contract")
	}
	if c.Issuer != "" || c.InternalOIDC != "" || c.ClientID != "" || c.ClientSecret != "" || c.AdminClientID != "" || c.AdminClientSecret != "" || c.ProvisionerClientID != "" || c.ProvisionerClientSecret != "" || c.SessionCipher != nil || len(c.SigningKey) != 0 || len(c.ContentKeys) != 0 || len(c.SetupTokenHash) != 0 || c.PublisherURL != "" || c.PublisherCredential != "" || len(c.PublisherPublicKey) != 0 || len(c.UpdatePublicKey) != 0 || c.Listen != "" || c.StaticDir != "" {
		t.Fatal("schema job retained unrelated secrets or serving configuration")
	}
	if c.PublicURL != "https://console.example.test" || c.DatabaseURL == "" || c.MigrationURL == "" || c.RuntimeRole == "" || c.ProjectorRole == "" {
		t.Fatal("schema job lost its required database or bootstrap metadata")
	}
}

func TestSchemaMigrationRejectsInvalidRequiredMetadata(t *testing.T) {
	for _, change := range []struct{ key, value string }{
		{"DATABASE_URL", ""}, {"MIGRATION_DATABASE_URL", ""}, {"APP_URL", ""},
		{"APP_URL", "image/png"}, {"PUBLIC_URL", "image/png"}, {"DB_RUNTIME_ROLE", "image/png"},
		{"DB_PROJECTOR_ROLE", "image/png"}, {"DB_PROJECTOR_ROLE", "milvago_runtime"},
		{"EDITION", "different-composition"}, {"MILVAGO_HISTORICAL_JOBS", "image/png"},
	} {
		t.Run(change.key+"="+change.value, func(t *testing.T) {
			schemaMigrationEnvironment(t)
			t.Setenv(change.key, change.value)
			if _, err := LoadConfig(); err == nil {
				t.Fatal("invalid schema migration metadata was accepted")
			}
		})
	}
}

func TestSchemaMigrationCannotInvokeIdentityBootstrap(t *testing.T) {
	var requests atomic.Int32
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "bootstrap must not reach identity", http.StatusInternalServerError)
	}))
	defer idp.Close()
	c := Config{Role: RoleSchemaMigrate, Issuer: idp.URL + "/realms/fixture", AdminClientSecret: "synthetic-admin-marker"}
	err := Bootstrap(context.Background(), c, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || !strings.Contains(err.Error(), "schema-only migration") || requests.Load() != 0 {
		t.Fatal("schema job entered database/key or identity bootstrap", err, requests.Load())
	}
}
