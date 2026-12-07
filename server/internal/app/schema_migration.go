package app

import (
	"os"
	"strings"
)

// The schema job never loads identity credentials or producer encryption roots.
// Identity convergence is a separate step after current authority is verified.
func loadSchemaMigrationConfig() (Config, error) {
	c := Config{
		Role:             RoleSchemaMigrate,
		DatabaseURL:      os.Getenv("DATABASE_URL"),
		MigrationURL:     os.Getenv("MIGRATION_DATABASE_URL"),
		RuntimeRole:      env("DB_RUNTIME_ROLE", "milvago_runtime"),
		ProjectorRole:    env("DB_PROJECTOR_ROLE", "milvago_projector"),
		AppURL:           strings.TrimRight(os.Getenv("APP_URL"), "/"),
		BootstrapEmail:   strings.ToLower(strings.TrimSpace(os.Getenv("BOOTSTRAP_EMAIL"))),
		OrganizationName: env("COMMUNITY_ORG_NAME", "Milvago"),
	}
	if err := validateRequiredConfig(&c); err != nil {
		return Config{}, err
	}
	if err := validateOriginConfig(&c); err != nil {
		return Config{}, err
	}
	if err := loadHistoricalServingSettings(&c); err != nil {
		return Config{}, err
	}
	return c, nil
}
