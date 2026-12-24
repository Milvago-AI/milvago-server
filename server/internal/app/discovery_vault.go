package app

import (
	"context"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Only the existing migration owner may read these bodies. The maintenance
// role can see a pending bit, never the rows, their ciphertext or subjects.
// A committed page is its own checkpoint: its envelopes now have the active
// version. A restart can rescan safely without keeping a privileged connection.
func migrateDiscoveryVault(ctx context.Context, owner *pgxpool.Pool, c Config) error {
	if len(c.vaultRoot) == 0 {
		return nil
	}
	if len(c.vaultRoot) != 32 || !c.RunsMigrations() {
		return errContentVault
	}
	rows, err := owner.Query(ctx, "SELECT id FROM public.organizations ORDER BY id")
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, org := range ids {
		var cursor discoveryObservationCursor
		for {
			next, err := migrateDiscoveryVaultPage(ctx, owner, c, org, cursor)
			if err != nil {
				return err
			}
			if !next.Set {
				break
			}
			cursor = next
		}
	}
	return nil
}

const discoveryVaultBatch = 16

type vaultObservation struct {
	at, until          time.Time
	id, device, sealed string
	fingerprint        [32]byte
}

func migrateDiscoveryVaultPage(ctx context.Context, owner *pgxpool.Pool, c Config, org string, cursor discoveryObservationCursor) (discoveryObservationCursor, error) {
	var done discoveryObservationCursor
	tx, err := tenantTx(ctx, owner, org)
	if err != nil {
		return done, err
	}
	defer tx.Rollback(ctx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return done, err
	}
	if err = historicalJobOwner(ctx, tx); err != nil {
		return done, err
	}
	if err = sharedBarrier(ctx, tx, org, true); err != nil {
		return done, err
	}
	a := &App{config: c}
	v, err := a.tenantVault(ctx, tx, org)
	if err != nil || v == nil {
		return done, errContentVault
	}
	var now time.Time
	var days int
	if err = tx.QueryRow(ctx, `SELECT statement_timestamp(),retention_days FROM public.settings WHERE organization_id=$1 FOR SHARE`, org).Scan(&now, &days); err != nil {
		return done, err
	}
	privacy, err := a.readPrivacy(ctx, tx, org)
	if err != nil {
		return done, err
	}
	if days < 1 || days > maxDataRetentionDays || privacy.Config.IdentityDays < 7 || privacy.Config.IdentityDays > maxDataRetentionDays {
		return done, errDiscoveryObservation
	}
	cutoff := now.UTC().AddDate(0, 0, -min(days, privacy.Config.IdentityDays))
	version := v.active[org]
	prefix := vaultPrefix + strconv.FormatUint(uint64(version), 10) + "."
	// Lock the original private row. A concurrent purge either wins before the
	// read or clears the newly wrapped value after this transaction commits.
	rows, err := tx.Query(ctx, `SELECT d.occurred_at,d.private_until,d.id,d.device_id,d.private_ciphertext,r.fingerprint
 FROM public.discovery_observations d LEFT JOIN public.discovery_observation_receipts r
 ON (r.organization_id,r.device_id,r.scope,r.sequence,r.page,r.pages,r.id,r.occurred_at,r.admitted_xid)
 = (d.organization_id,d.device_id,d.scope,d.sequence,d.page,d.pages,d.id,d.occurred_at,d.admitted_xid)
 WHERE d.organization_id=$1 AND d.occurred_at >= $2 AND d.private_until>statement_timestamp()
 AND d.private_ciphertext<>'' AND NOT starts_with(d.private_ciphertext,$3)
 AND (NOT $4 OR (d.occurred_at,d.id,d.device_id)>($5::timestamptz,nullif($6,'')::uuid,nullif($7,'')::uuid))
 ORDER BY d.occurred_at,d.id,d.device_id LIMIT $8 FOR UPDATE OF d`,
		org, cutoff, prefix, cursor.Set, cursor.At, cursor.ID, cursor.Device, discoveryVaultBatch)
	if err != nil {
		return done, err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (vaultObservation, error) {
		var value vaultObservation
		var digest []byte
		if e := row.Scan(&value.at, &value.until, &value.id, &value.device, &value.sealed, &digest); e != nil || len(digest) != 32 {
			return value, errDiscoveryObservation
		}
		copy(value.fingerprint[:], digest)
		return value, nil
	})
	if err != nil {
		return done, err
	}
	if len(items) == 0 {
		return done, nil
	}
	// Use only the fenced snapshot, without requesting another pooled connection.
	reader := &App{config: Config{ContentKeys: c.ContentKeys, vault: v}}
	for _, item := range items {
		body, err := reader.openDiscoveryObservation(now, org, item.device, item.id, item.until, item.fingerprint, item.sealed)
		clear(body)
		if err != nil {
			return done, errDiscoveryObservation
		}
		sealed, err := v.rewrap(reader, org, discoveryObservationPurpose(item.id, item.until), item.sealed)
		if err != nil || len(sealed) > 192<<10 {
			return done, errContentVault
		}
		tag, err := tx.Exec(ctx, `UPDATE public.discovery_observations SET private_ciphertext=$1
 WHERE organization_id=$2 AND occurred_at=$3 AND id=$4 AND device_id=$5 AND private_until=$6
 AND private_until>clock_timestamp() AND private_ciphertext=$7`, sealed, org, item.at, item.id, item.device, item.until, item.sealed)
		if err != nil {
			return done, err
		}
		if tag.RowsAffected() != 1 {
			return done, errDiscoveryObservation
		}
	}
	tag, err := tx.Exec(ctx, `UPDATE public.content_vault_progress SET migrated=migrated+$3,updated_at=clock_timestamp()
 WHERE organization_id=$1 AND version=$2`, org, version, len(items))
	if err != nil {
		return done, err
	}
	if tag.RowsAffected() != 1 {
		return done, errContentVault
	}
	if err = audit(ctx, tx, org, "system", "vault.discovery.rewrapped", strconv.FormatUint(uint64(version), 10)); err != nil {
		return done, err
	}
	if err = tx.Commit(ctx); err != nil {
		return done, err
	}
	if len(items) < discoveryVaultBatch {
		return done, nil
	}
	last := items[len(items)-1]
	return discoveryObservationCursor{At: last.at, ID: last.id, Device: last.device, Set: true}, nil
}
