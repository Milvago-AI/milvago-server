package app

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

const devicePresenceDueSQL = `(last_seen IS NULL OR last_seen<=now()-interval '4 seconds' OR last_seen>now())`
const devicePresenceTouchSQL = `UPDATE public.devices SET last_seen=now() WHERE organization_id=$1 AND id=$2 AND ` + devicePresenceDueSQL

func (a *App) touchDevicePresence(ctx context.Context, tx pgx.Tx, org, device string) error {
	_, err := tx.Exec(ctx, devicePresenceTouchSQL, org, device)
	return err
}

// The caller already holds the live credential/status row lock. Compare against
// that same transaction, never a process-local identity or authorization cache.
func (a *App) persistDeviceHeartbeat(ctx context.Context, tx pgx.Tx, org, device string, user *string, browsers []byte, version *string, collector []byte, negotiate func([]string) []string) error {
	return a.persistDeviceHeartbeatCompared(ctx, tx, org, device, user, browsers, version, collector, nil, negotiate)
}

func (a *App) persistDeviceHeartbeatCompared(ctx context.Context, tx pgx.Tx, org, device string, user *string, browsers []byte, version *string, collector []byte, comparison *heartbeatComparison, negotiate func([]string) []string) error {
	update, err := a.prepareDeviceHeartbeatCompared(ctx, tx, org, device, user, browsers, version, collector, comparison, negotiate)
	if err != nil || !update.needed() {
		return err
	}
	args := []any{org, device}
	assignments := []string{"last_seen=now()"}
	add := func(column string, value any) {
		args = append(args, value)
		assignments = append(assignments, fmt.Sprintf("%s=$%d", column, len(args)))
	}
	if update.user != nil {
		add("os_user", *update.user)
	}
	if update.browsers != nil {
		add("browsers", update.browsers)
	}
	if update.version != nil {
		add("version", *update.version)
	}
	if update.collector != nil {
		add("collector_health", update.collector)
	}
	if update.capabilities != nil {
		add("capabilities", update.capabilities)
	}
	_, err = tx.Exec(ctx, `UPDATE devices SET `+strings.Join(assignments, ",")+` WHERE organization_id=$1 AND id=$2`, args...)
	return err
}

type deviceHeartbeatUpdate struct {
	user, version                     *string
	browsers, collector, capabilities []byte
	presenceDue                       bool
}

func (u deviceHeartbeatUpdate) needed() bool {
	return u.presenceDue || u.user != nil || u.version != nil || u.browsers != nil || u.collector != nil || u.capabilities != nil
}

// With a locked comparison, preparation performs no SQL and cannot publish a
// partial update. The group may combine these fixed-column changes atomically.
func (a *App) prepareDeviceHeartbeatCompared(ctx context.Context, tx pgx.Tx, org, device string, user *string, browsers []byte, version *string, collector []byte, comparison *heartbeatComparison, negotiate func([]string) []string) (deviceHeartbeatUpdate, error) {
	var update deviceHeartbeatUpdate
	var cipher string
	var capabilities []string
	var browserChanged, versionChanged, collectorChanged, presenceDue bool
	var err error
	if comparison != nil {
		if err = comparison.take(tx, org, device, browsers, version, collector); err != nil {
			return update, err
		}
		cipher, capabilities = comparison.cipher, comparison.capabilities
		browserChanged, versionChanged, presenceDue = comparison.browserChanged, comparison.versionChanged, comparison.presenceDue
		collectorChanged = comparison.collectorChanged
	} else {
		err = tx.QueryRow(ctx, `SELECT os_user,capabilities,
	 $3::jsonb IS NOT NULL AND browsers IS DISTINCT FROM $3::jsonb,
	 $4::text IS NOT NULL AND version IS DISTINCT FROM $4::text,
	 $5::jsonb IS NOT NULL AND collector_health IS DISTINCT FROM $5::jsonb,
	 `+devicePresenceDueSQL+`
	 FROM devices WHERE organization_id=$1 AND id=$2`, org, device, browsers, version, collector).Scan(&cipher, &capabilities, &browserChanged, &versionChanged, &collectorChanged, &presenceDue)
		if err != nil {
			return update, err
		}
	}
	update.presenceDue = presenceDue
	if user != nil {
		// A cold cache must not require another pool connection while
		// the heartbeat already holds the tenant transaction and row lock.
		identity := a
		if len(a.config.vaultRoot) != 0 && strings.HasPrefix(cipher, vaultPrefix) {
			vault, err := a.tenantVault(ctx, tx, org)
			if err != nil {
				return update, err
			}
			identity = &App{config: Config{vault: vault}}
		}
		current, err := identity.openIdentity(org, "device-user:"+device, cipher)
		if err != nil {
			return update, err
		}
		if current != *user {
			next, err := identity.sealTenantIdentity(ctx, tx, org, "device-user:"+device, *user)
			if err != nil {
				return update, err
			}
			update.user = &next
		}
	}
	if browserChanged {
		update.browsers = browsers
	}
	if versionChanged {
		update.version = version
	}
	if collectorChanged {
		update.collector = collector
	}
	if next := negotiate(capabilities); !slices.Equal(next, capabilities) {
		raw, err := json.Marshal(next)
		if err != nil {
			return update, err
		}
		update.capabilities = raw
	}
	// Multiple policy/heartbeat requests may arrive in the same synchronization
	// pass. A four-second bound keeps presence fresher than five seconds while
	// avoiding additional row versions when nothing else has changed.
	return update, nil
}
