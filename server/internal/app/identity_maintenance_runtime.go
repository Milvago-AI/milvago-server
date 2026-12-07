package app

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func loadIdentityMaintenanceConfig() (Config, error) {
	if env("EDITION", Edition) != Edition {
		return Config{}, errors.New("EDITION does not match the compiled server composition")
	}
	dsn := os.Getenv("IDENTITY_MAINTENANCE_DATABASE_URL")
	if dsn == "" {
		return Config{}, errors.New("IDENTITY_MAINTENANCE_DATABASE_URL is required")
	}
	maximum, err := strconv.Atoi(env("MILVAGO_IDENTITY_MAINTENANCE_BATCH", "500"))
	if err != nil || maximum < 1 || maximum > 5000 {
		return Config{}, errors.New("MILVAGO_IDENTITY_MAINTENANCE_BATCH must be between 1 and 5000")
	}
	return Config{Role: RoleIdentityMaintenance, MigrationURL: dsn, IdentityMaintenanceBatch: maximum}, nil
}

// This storage worker owns no listener, identity client or encryption keys.
// It stops at local erasure progress; final external authority is a separate job.
func RunIdentityMaintenance(ctx context.Context, c Config, log *slog.Logger) error {
	if c.ProcessRole() != RoleIdentityMaintenance || c.MigrationURL == "" || c.IdentityMaintenanceBatch < 1 || c.IdentityMaintenanceBatch > 5000 || c.DatabaseURL != "" || c.Listen != "" || c.Issuer != "" || c.ClientSecret != "" || c.SessionCipher != nil || len(c.ContentKeys) != 0 || len(c.SigningKey) != 0 {
		return errors.New("invalid keyless identity maintenance configuration")
	}
	if log == nil {
		log = slog.Default()
	}
	cfg, err := pgxpool.ParseConfig(c.MigrationURL)
	if err != nil || cfg.MinConns > 1 {
		return errors.New("invalid identity maintenance database configuration")
	}
	cfg.MaxConns, cfg.MinConns = 1, 0
	cfg.ConnConfig.RuntimeParams["application_name"] = "milvago-identity-maintenance"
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
		return errors.New("could not initialize identity maintenance connection")
	}
	defer pool.Close()
	startup, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var safe bool
	err = pool.QueryRow(startup, `SELECT current_user=session_user AND NOT(rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
 AND NOT pg_is_in_recovery() AND NOT current_setting('transaction_read_only')::boolean
 AND EXISTS(SELECT 1 FROM pg_class WHERE oid=to_regclass('public.shadow_events') AND relowner=current_user::regrole)
 FROM pg_roles WHERE rolname=current_user`).Scan(&safe)
	if err != nil || !safe {
		if ctx.Err() != nil {
			return nil
		}
		return errors.New("identity maintenance requires its restricted storage owner")
	}
	for {
		ready, err := identityMaintenanceStorageReady(startup, pool)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("identity maintenance storage could not be verified")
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
			return errors.New("identity maintenance storage migration is not ready")
		case <-timer.C:
		}
	}
	cancel()
	state := identityMaintenanceState{}
	lastWarning := time.Time{}
	for ctx.Err() == nil {
		_, err := processIdentityMaintenanceBatch(ctx, pool, &state, c.IdentityMaintenanceBatch)
		if err != nil && ctx.Err() == nil && time.Since(lastWarning) >= 30*time.Second {
			log.Warn("identity maintenance deferred; durable jobs will be retried")
			lastWarning = time.Now()
		}
		// Delay after work rather than accumulating ticks during a slow batch.
		timer := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return nil
}

func identityMaintenanceStorageReady(ctx context.Context, pool *pgxpool.Pool) (bool, error) {
	var ready bool
	err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.schema_migrations WHERE version=$1)
 AND (SELECT count(*)=8 AND bool_and(c.relowner=current_user::regrole AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity AND c.relkind IN('r','p'))
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'
 AND c.relname IN('identity_maintenance_scan','identity_binding_bootstrap','identity_binding_windows','conversation_erasure_jobs','identity_erasure_repair_fences','identity_read_floors','readmodel_conversation_global','identity_erasure_auxiliary_progress'))
 AND (SELECT count(*)=6 FROM unnest(ARRAY['public.record_identity_binding(uuid,uuid,uuid,integer)','public.close_identity_binding(uuid,uuid)',
 'public.resolve_identity_binding(uuid,uuid,timestamptz)','public.request_identity_erasure(uuid,uuid)','public.identity_erasure_pending(uuid,uuid)','public.fence_erasing_saved_filter_subject()']) s(signature)
 WHERE to_regprocedure(s.signature) IS NOT NULL)`, runtimeSchemaVersion).Scan(&ready)
	return ready, err
}
