package app

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var errRecoveryLegacyLease = errors.New("legacy process lost its recovery exclusion lease")

type recoveryLegacyLeaseKey struct{}

// RecoveryLegacyLease owns one dedicated connection, in addition to the bounded
// SQL pools. Keep it until requests, background tasks and all pools have drained.
// It serializes local SQL activation, not external identity or physical failover.
type RecoveryLegacyLease struct {
	conn                                         *pgx.Conn
	ctx                                          context.Context
	cancel                                       context.CancelCauseFunc
	migrationURL, databaseURL, runtimeRole, role string
	stop, done                                   chan struct{}
	once                                         sync.Once
	closed, lost                                 atomic.Bool
	closeErr                                     error
}

func legacyRecoveryProcess(c Config) bool {
	return c.ProcessRole() == RoleAll || c.ProcessRole() == RoleMigrate
}

func AcquireRecoveryLegacyLease(parent context.Context, c Config) (*RecoveryLegacyLease, error) {
	if !legacyRecoveryProcess(c) || c.recoveryBoot != nil || strings.TrimSpace(c.MigrationURL) == "" || strings.TrimSpace(c.DatabaseURL) == "" || parent.Value(recoveryLegacyLeaseKey{}) != nil {
		return nil, errRecoveryBootProof
	}
	cfg, err := pgxpool.ParseConfig(c.MigrationURL)
	if err != nil {
		return nil, errRecoveryBootProof
	}
	ctx, cancel := context.WithCancelCause(parent)
	startup, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	config := cfg.ConnConfig.Copy()
	installDatabaseDurabilityGuard(config)
	config.RuntimeParams["application_name"] = "milvago-legacy-lease"
	limit := 5 * time.Second
	if deadline, ok := startup.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			cancel(context.Canceled)
			return nil, errRecoveryBootProof
		}
		limit = min(limit, remaining)
	}
	if config.ConnectTimeout <= 0 || config.ConnectTimeout > limit {
		config.ConnectTimeout = limit
	}
	conn, err := pgx.ConnectConfig(startup, config)
	if err != nil {
		cancel(context.Canceled)
		return nil, errRecoveryBootProof
	}
	fail := func() (*RecoveryLegacyLease, error) {
		cancel(context.Canceled)
		closing, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		_ = conn.Close(closing)
		return nil, errRecoveryBootProof
	}
	var owner bool
	err = conn.QueryRow(startup, `SELECT current_user=session_user
  AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
  AND pg_catalog.has_database_privilege(current_user,current_database(),'CREATE')
  AND (pg_catalog.to_regclass('public.organizations') IS NULL OR EXISTS(
   SELECT 1 FROM pg_catalog.pg_class WHERE oid=pg_catalog.to_regclass('public.organizations') AND relowner=r.oid))
  FROM pg_catalog.pg_roles r WHERE rolname=current_user`).Scan(&owner)
	if err != nil || !owner {
		return fail()
	}
	if _, err = conn.Exec(startup, recoveryActivationFenceShared); err != nil {
		return fail()
	}
	if err = requireRecoveryAuthorityAbsent(startup, conn); err != nil {
		return fail()
	}
	lease := &RecoveryLegacyLease{conn: conn, cancel: cancel, migrationURL: c.MigrationURL,
		databaseURL: c.DatabaseURL, runtimeRole: c.RuntimeRole, role: c.ProcessRole(),
		stop: make(chan struct{}), done: make(chan struct{})}
	lease.ctx = context.WithValue(ctx, recoveryLegacyLeaseKey{}, lease)
	go lease.watch()
	return lease, nil
}

func (lease *RecoveryLegacyLease) Context() context.Context { return lease.ctx }

func (lease *RecoveryLegacyLease) Err() error {
	if lease.lost.Load() {
		return errRecoveryLegacyLease
	}
	return nil
}

// Direct migration callers receive a call-scoped lease. The executable acquires
// it before startup and passes its context through migration and Bootstrap.
func retainRecoveryLegacyLease(ctx context.Context, c Config) (context.Context, *RecoveryLegacyLease, bool, error) {
	if value := ctx.Value(recoveryLegacyLeaseKey{}); value != nil {
		lease, ok := value.(*RecoveryLegacyLease)
		if !ok || lease == nil || lease.closed.Load() || lease.lost.Load() || lease.ctx.Err() != nil || ctx.Err() != nil ||
			lease.migrationURL != c.MigrationURL || lease.databaseURL != c.DatabaseURL ||
			lease.runtimeRole != c.RuntimeRole || lease.role != c.ProcessRole() || c.recoveryBoot != nil {
			return ctx, nil, false, errRecoveryBootProof
		}
		return ctx, lease, false, nil
	}
	lease, err := AcquireRecoveryLegacyLease(ctx, c)
	if err != nil {
		return ctx, nil, false, err
	}
	return lease.Context(), lease, true, nil
}

func (lease *RecoveryLegacyLease) watch() {
	defer close(lease.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-lease.stop:
			return
		case <-ticker.C:
		}
		// Normal cancellation starts draining; keep the lease until explicit Close.
		// A missing connection or lock cancels the process and is never reconnected.
		check, cancel := context.WithTimeout(context.Background(), time.Second)
		var held bool
		err := lease.conn.QueryRow(check, `WITH key AS(
   SELECT pg_catalog.hashtextextended('milvago/recovery/activation-fence/v1',0) AS value)
   SELECT NOT pg_catalog.pg_is_in_recovery() AND EXISTS(
    SELECT 1 FROM pg_catalog.pg_locks l CROSS JOIN key k
    WHERE l.pid=pg_catalog.pg_backend_pid() AND l.locktype='advisory' AND l.mode='ShareLock' AND l.granted
    AND l.classid=((k.value>>32)&4294967295)::oid AND l.objid=(k.value&4294967295)::oid AND l.objsubid=1)`).Scan(&held)
		cancel()
		if err != nil || !held {
			lease.lost.Store(true)
			lease.cancel(errRecoveryLegacyLease)
			return
		}
	}
}

func (lease *RecoveryLegacyLease) Close() error {
	lease.once.Do(func() {
		lease.closed.Store(true)
		lease.cancel(context.Canceled)
		close(lease.stop)
		<-lease.done
		closing, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := lease.conn.Close(closing); err != nil {
			lease.closeErr = errRecoveryLegacyLease
		}
	})
	return lease.closeErr
}
