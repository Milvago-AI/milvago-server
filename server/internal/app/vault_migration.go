package app

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// A fixed list of database identifiers, never request parameters. Progress is
// the last primary key visited, even if the row already used the active key.
type vaultColumn struct{ table, first, second, column, purpose string }

var errDiscoveryRewrapPending = errors.New("discovery vault requires owner migration")

var vaultColumns = []vaultColumn{
	{"installer_profiles", "id", "", "secret_ciphertext", "deployment-key:"},
	{"installer_installations", "profile_id", "installation_id", "credential_ciphertext", "installer-installation:"},
	{"privacy_settings", "organization_id", "", "alias_key", "identity-key"},
	{"devices", "id", "", "hostname_ciphertext", "device-name:"},
	{"devices", "id", "", "os_user", "device-user:"},
	{"collaborators", "id", "", "display_name", "identity-name:"},
	{"collaborators", "id", "", "email", "identity-email:"},
	{"collaborators", "id", "", "subject_ciphertext", "identity-subject:"},
	{"shadow_content", "device_id", "event_id", "encrypted", "event:"},
	{"shadow_events", "device_id", "id", "user", "event-user:"},
}

const vaultProgressSchema = `
CREATE TABLE IF NOT EXISTS content_vault_progress(
 organization_id uuid PRIMARY KEY REFERENCES organizations ON DELETE CASCADE,
 version bigint NOT NULL CHECK(version BETWEEN 1 AND 4294967295),
 phase integer NOT NULL DEFAULT 0 CHECK(phase>=0),
 first_id uuid, second_id uuid, migrated bigint NOT NULL DEFAULT 0,
 updated_at timestamptz NOT NULL DEFAULT now(), completed_at timestamptz
);
ALTER TABLE content_vault_progress ENABLE ROW LEVEL SECURITY;
ALTER TABLE content_vault_progress FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON content_vault_progress;
CREATE POLICY tenant ON content_vault_progress
 USING (organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK (organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
`

func (v *contentVault) rewrap(a *App, org, purpose, text string) (string, error) {
	if text == "" {
		return "", nil
	}
	var old []byte
	var err error
	if strings.HasPrefix(text, vaultPrefix) {
		old, err = v.open(org, purpose, text)
	} else {
		old, err = a.openShadow(org, purpose, text)
	}
	if err != nil {
		return "", errContentVault
	}
	defer clear(old)
	if strings.HasPrefix(text, vaultPrefix+strconv.FormatUint(uint64(v.active[org]), 10)+".") {
		return text, nil
	}
	encoded, err := v.seal(org, purpose, old)
	if err != nil {
		return "", err
	}
	check, err := v.open(org, purpose, encoded)
	defer clear(check)
	if err != nil || !bytes.Equal(old, check) {
		return "", errContentVault
	}
	return encoded, nil
}

type migrationRow struct {
	first, second string
	text          []byte
}

func (c vaultColumn) page(ctx context.Context, tx pgx.Tx, org, after, next string, limit int) ([]migrationRow, error) {
	first := pgx.Identifier{c.first}.Sanitize()
	second := "NULL::uuid"
	column := pgx.Identifier{c.column}.Sanitize()
	order := first
	if c.second != "" {
		second = pgx.Identifier{c.second}.Sanitize()
		order += "," + second
	}
	args := []any{org, limit}
	where := "organization_id=$1"
	if c.table == "installer_profiles" {
		where += " AND platform IS NULL AND NOT revoked"
	}
	if c.table == "shadow_content" {
		where += " AND expires_at>clock_timestamp()"
	}
	if after != "" {
		args = append(args, after)
		if c.second != "" {
			where += " AND (" + order + ")>($3::uuid,$4::uuid)"
			args = append(args, next)
		} else {
			where += " AND " + first + ">$3::uuid"
		}
	}
	// Never advance beyond a locked row. The transaction's short lock timeout
	// aborts this page, and the next invocation resumes at the same cursor.
	rows, err := tx.Query(ctx, "SELECT "+first+"::text,coalesce("+second+"::text,''),"+column+" FROM "+pgx.Identifier{c.table}.Sanitize()+" WHERE "+where+" ORDER BY "+order+" LIMIT $2 FOR UPDATE", args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (migrationRow, error) {
		var item migrationRow
		err := row.Scan(&item.first, &item.second, &item.text)
		return item, err
	})
}

func (c vaultColumn) migrate(ctx context.Context, tx pgx.Tx, a *App, v *contentVault, org string, row migrationRow) (bool, error) {
	purpose := c.purpose + row.first
	if c.second != "" {
		purpose += ":" + row.second
	}
	if c.table == "installer_profiles" {
		purpose = c.purpose + org
	}
	if c.table == "privacy_settings" {
		purpose = c.purpose
	}
	updated, err := v.rewrap(a, org, purpose, string(row.text))
	if err != nil || updated == string(row.text) {
		return false, err
	}
	var value any = updated
	if c.table == "shadow_content" {
		value = []byte(updated)
	}
	args := []any{org, value, row.first}
	where := "organization_id=$1 AND " + pgx.Identifier{c.first}.Sanitize() + "=$3"
	if c.second != "" {
		where += " AND " + pgx.Identifier{c.second}.Sanitize() + "=$4"
		args = append(args, row.second)
	}
	tag, err := tx.Exec(ctx, "UPDATE "+pgx.Identifier{c.table}.Sanitize()+" SET "+pgx.Identifier{c.column}.Sanitize()+"=$2 WHERE "+where, args...)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() != 1 {
		return false, errContentVault
	}
	return true, nil
}

// Rotation resets the cursor in the key transaction. The tenant/version
// lock and progress row make retries safe across several maintenance replicas.
func (a *App) advanceVault(ctx context.Context, org string, limit int) (bool, error) {
	if len(a.config.vaultRoot) != 32 || limit < 1 || limit > 100 {
		return false, errContentVault
	}
	tx, err := tenantTx(ctx, a.db, org)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SET LOCAL lock_timeout='500ms'`); err != nil {
		return false, err
	}
	v, err := a.tenantVault(ctx, tx, org)
	if err != nil {
		return false, err
	}
	var phase int
	var first, second string
	var done bool
	err = tx.QueryRow(ctx, `SELECT phase,coalesce(first_id::text,''),coalesce(second_id::text,''),completed_at IS NOT NULL FROM content_vault_progress WHERE organization_id=$1 AND version=$2 FOR UPDATE`, org, v.active[org]).Scan(&phase, &first, &second, &done)
	if err != nil {
		return false, err
	}
	if done {
		return true, nil
	}
	count := 0
	if phase < len(vaultColumns) {
		c := vaultColumns[phase]
		items, err := c.page(ctx, tx, org, first, second, limit)
		if err != nil {
			return false, err
		}
		for _, item := range items {
			changed, err := c.migrate(ctx, tx, a, v, org, item)
			if err != nil {
				return false, err
			}
			if changed {
				count++
			}
			first, second = item.first, item.second
		}
		if len(items) < limit {
			phase++
			first = ""
			second = ""
		}
	} else {
		var pending bool
		if err = tx.QueryRow(ctx, `SELECT public.discovery_vault_pending($1)`, org).Scan(&pending); err != nil {
			return false, err
		}
		if pending {
			return false, errDiscoveryRewrapPending
		}
		count, err = a.migrateEditionSecrets(ctx, tx, v, org)
		if err != nil {
			return false, err
		}
		done = true
	}
	_, err = tx.Exec(ctx, `UPDATE content_vault_progress SET phase=$2,first_id=nullif($3,'')::uuid,second_id=nullif($4,'')::uuid,migrated=migrated+$5,updated_at=clock_timestamp(),completed_at=CASE WHEN $6 THEN clock_timestamp() END WHERE organization_id=$1`, org, phase, first, second, count, done)
	if err != nil {
		return false, err
	}
	if done {
		if err = audit(ctx, tx, org, "system", "vault.migration.complete", strconv.FormatUint(uint64(v.active[org]), 10)); err != nil {
			return false, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	a.crypto.vaultRewrapped.Add(uint64(count))
	return done, nil
}

func (a *App) advanceVaultFleet(ctx context.Context) error {
	if len(a.config.vaultRoot) == 0 {
		return nil
	}
	rows, err := a.db.Query(ctx, `SELECT id FROM organizations ORDER BY id`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	var problems []error
	for _, org := range ids {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		budget, cancel := context.WithTimeout(ctx, 2*time.Second)
		for page := 0; page < 16; page++ {
			done, err := a.advanceVault(budget, org, 100)
			if err != nil {
				a.crypto.vaultErrors.Add(1)
				if budget.Err() == nil {
					problems = append(problems, err)
				}
				break
			}
			if done {
				break
			}
		}
		cancel()
	}
	return errors.Join(problems...)
}
