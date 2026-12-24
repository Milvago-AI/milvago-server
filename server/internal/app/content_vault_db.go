package app

import (
	"context"
	"github.com/jackc/pgx/v5"
)

// Only the explicit first transition can provision an existing organization.
// Run under the migration role in the same transaction as the grants.
const contentVaultSchema = `
CREATE TABLE IF NOT EXISTS organization_crypto_keys (
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  purpose text NOT NULL CHECK (purpose='content'),
  version bigint NOT NULL CHECK (version BETWEEN 1 AND 4294967295),
  wrapped bytea NOT NULL CHECK (octet_length(wrapped)=60),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id,purpose,version)
);
ALTER TABLE organization_crypto_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE organization_crypto_keys FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON organization_crypto_keys;
CREATE POLICY tenant ON organization_crypto_keys
  USING (current_user <> 'milvago_lookup' AND organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
  WITH CHECK (current_user <> 'milvago_lookup' AND organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
`

// A tenant transaction supplies an independent RLS boundary. Never derive the
// current version from a ciphertext or allow a lost key to be regenerated.
func readContentKeys(ctx context.Context, tx pgx.Tx, org string) ([]wrappedContentKey, error) {
	rows, err := tx.Query(ctx, `SELECT version,wrapped FROM organization_crypto_keys
		WHERE organization_id=$1 AND purpose='content' ORDER BY version`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []wrappedContentKey
	for rows.Next() {
		record := wrappedContentKey{Org: org}
		if err := rows.Scan(&record.Version, &record.Wrapped); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func lockContentRotation(ctx context.Context, tx pgx.Tx, org string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('milvago/v3/content/' || $1::text,0))`, org)
	return err
}

// The caller commits the row before publishing a new immutable snapshot.
// expected=0 is reserved for an explicit first provisioning operation.
func rotateContentKey(ctx context.Context, tx pgx.Tx, root []byte, org string, expected uint32) error {
	if err := lockContentRotation(ctx, tx, org); err != nil {
		return err
	}
	records, err := readContentKeys(ctx, tx, org)
	if err != nil {
		return err
	}
	if len(records) != 0 {
		previous, err := loadContentVault(root, records)
		if err != nil || previous.active[org] != expected {
			return errContentVault
		}
	} else if expected != 0 {
		return errContentVault
	}
	if uint32(len(records)) != expected || expected == ^uint32(0) {
		return errContentVault
	}
	next, err := mintContentKey(root, org, expected+1)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE organizations SET content_key_version=$2 WHERE id=$1 AND content_key_version=$3 AND id=nullif(current_setting('milvago.organization_id',true),'')::uuid`, org, next.Version, expected)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errContentVault
	}
	_, err = tx.Exec(ctx, `INSERT INTO organization_crypto_keys(organization_id,purpose,version,wrapped)
		VALUES($1,'content',$2,$3)`, org, next.Version, next.Wrapped)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO content_vault_progress(organization_id,version) VALUES($1,$2) ON CONFLICT(organization_id) DO UPDATE SET version=excluded.version,phase=0,first_id=NULL,second_id=NULL,migrated=0,updated_at=clock_timestamp(),completed_at=NULL`, org, next.Version)
	return err
}
