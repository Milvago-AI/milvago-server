package app

import (
	"context"
	"errors"
	"os"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var errProductionReadmodelMigration = errors.New("production readmodel migration requires its isolated schema job before recovery authority activation")

func productionReadmodelMigrationOption() (bool, error) {
	switch os.Getenv("MILVAGO_PRODUCTION_READMODELS") {
	case "", "0", "false":
		return false, nil
	case "1", "true":
		if env("MILVAGO_ROLE", RoleAll) != RoleSchemaMigrate {
			return false, errProductionReadmodelMigration
		}
		return true, nil
	default:
		return false, errProductionReadmodelMigration
	}
}

func validateProductionReadmodelMigrationConfig(c Config) error {
	if !c.ProductionReadmodels {
		return nil
	}
	principal := regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
	if c.ProcessRole() != RoleSchemaMigrate || c.recoveryBoot != nil ||
		c.DatabaseURL == "" || c.MigrationURL == "" || !principal.MatchString(c.RuntimeRole) ||
		!principal.MatchString(c.ProjectorRole) || c.RuntimeRole == c.ProjectorRole {
		return errProductionReadmodelMigration
	}
	return nil
}

// Every bounded migration borrow takes the activation lock before catalog or
// source locks. A concurrent recovery activation may win between stages; the
// next borrow then refuses before further DDL, preserving resumable preparation.
func attachProductionReadmodelMigrationFence(cfg *pgxpool.Config) {
	attachRecoveryPoolBorrowGuard(cfg, func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `SELECT pg_catalog.pg_advisory_lock(pg_catalog.hashtextextended('milvago/recovery/activation-fence/v1',0))`)
		return err
	}, func(ctx context.Context, conn *pgx.Conn) error {
		var owner bool
		err := conn.QueryRow(ctx, `SELECT current_user=session_user
 AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
 AND pg_catalog.has_database_privilege(current_user,pg_catalog.current_database(),'CREATE')
 AND (pg_catalog.to_regclass('public.organizations') IS NULL OR EXISTS(
  SELECT 1 FROM pg_catalog.pg_class WHERE oid=pg_catalog.to_regclass('public.organizations') AND relowner=r.oid))
 FROM pg_catalog.pg_roles r WHERE rolname=current_user`).Scan(&owner)
		if err != nil || !owner {
			return errProductionReadmodelMigration
		}
		return requireRecoveryAuthorityAbsent(ctx, conn)
	}, releaseProductionReadmodelMigrationFence)
}

func releaseProductionReadmodelMigrationFence(conn *pgx.Conn) bool {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var released bool
	return conn.QueryRow(ctx, `SELECT pg_catalog.pg_advisory_unlock(pg_catalog.hashtextextended('milvago/recovery/activation-fence/v1',0))`).Scan(&released) == nil && released
}
