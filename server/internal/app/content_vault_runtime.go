package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This marker prevents accidentally starting a legacy writer after enabling
// the vault, or silently replacing the wrapping key when a secret is lost.
func vaultMarker(root []byte) []byte {
	mac := hmac.New(sha512.New384, root)
	mac.Write([]byte("milvago/v3/content/vault"))
	return mac.Sum(nil)
}

func initializeVault(ctx context.Context, tx pgx.Tx, c Config, role string) error {
	if _, err := tx.Exec(ctx, contentVaultSchema+vaultProgressSchema+`
 CREATE TABLE IF NOT EXISTS content_vault_marker(singleton boolean PRIMARY KEY CHECK(singleton),tag bytea NOT NULL CHECK(octet_length(tag)=48));
 ALTER TABLE organizations ADD COLUMN IF NOT EXISTS content_key_version bigint NOT NULL DEFAULT 0 CHECK(content_key_version BETWEEN 0 AND 4294967295);
 GRANT SELECT ON content_vault_marker TO `+role+`;
 GRANT SELECT,INSERT,UPDATE ON content_vault_progress TO `+role+`; GRANT SELECT,INSERT ON organization_crypto_keys TO `+role); err != nil {
		return err
	}
	var marker []byte
	err := tx.QueryRow(ctx, `SELECT tag FROM content_vault_marker WHERE singleton`).Scan(&marker)
	if err == nil {
		if len(c.vaultRoot) != 32 || !hmac.Equal(marker, vaultMarker(c.vaultRoot)) {
			return errContentVault
		}
		return nil
	}
	if err != pgx.ErrNoRows {
		return err
	}
	if len(c.vaultRoot) == 0 {
		return nil
	}
	if len(c.vaultRoot) != 32 || [32]byte(c.vaultRoot) == [32]byte{} {
		return errContentVault
	}
	// The initial key set and switch are committed in the same schema transaction.
	rows, err := tx.Query(ctx, `SELECT id FROM organizations ORDER BY id FOR UPDATE`)
	if err != nil {
		return err
	}
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, org := range orgs {
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, org); err != nil {
			return err
		}
		if err = rotateContentKey(ctx, tx, c.vaultRoot, org, 0); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id','',true)`); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO content_vault_marker VALUES(true,$1)`, vaultMarker(c.vaultRoot))
	return err
}

func verifyVaultStartup(ctx context.Context, db *pgxpool.Pool, c Config) error {
	var tag []byte
	err := db.QueryRow(ctx, `SELECT tag FROM content_vault_marker WHERE singleton`).Scan(&tag)
	if err == pgx.ErrNoRows && len(c.vaultRoot) == 0 {
		return nil
	}
	if err != nil || len(c.vaultRoot) != 32 || !hmac.Equal(tag, vaultMarker(c.vaultRoot)) {
		return errContentVault
	}
	// Fail before accepting new writes on a partial restore. The marker alone
	// cannot prove that the historical version rows survived the backup.
	rows, err := db.Query(ctx, "SELECT id FROM organizations ORDER BY id")
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	a := &App{db: db, config: c}
	for _, id := range ids {
		tx, err := tenantTx(ctx, db, id)
		if err != nil {
			return err
		}
		v, err := a.tenantVault(ctx, tx, id)
		if err == nil {
			var found bool
			err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM content_vault_progress WHERE organization_id=$1 AND version=$2)`, id, v.active[id]).Scan(&found)
			if err == nil && !found {
				err = errContentVault
			}
		}
		tx.Rollback(ctx)
		if err != nil {
			return err
		}
	}
	return nil
}

// Reads cache authenticated committed snapshots. A missing version may have
// been published by another replica. Never derive keys from the ciphertext.
type vaultReaders struct{ byOrg sync.Map }

func (a *App) readVault(org, text string) (*contentVault, error) {
	if len(a.config.vaultRoot) == 0 {
		return a.config.vault, nil
	}
	if !uuidPattern.MatchString(org) {
		return nil, errContentVault
	}
	label, _, ok := strings.Cut(strings.TrimPrefix(text, vaultPrefix), ".")
	if !ok || len(label) > 10 {
		return nil, errContentVault
	}
	version, ok := vaultVersion(label)
	if !ok {
		return nil, errContentVault
	}
	if value, ok := a.readers.byOrg.Load(org); ok {
		v := value.(*contentVault)
		if v.active[org] >= version {
			return v, nil
		}
	}
	// Avoid waiting indefinitely for a second connection if a read handler
	// already holds a tenant transaction and the pool is saturated.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tx, err := tenantTx(ctx, a.db, org)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	v, err := a.tenantVault(ctx, tx, org)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	a.readers.byOrg.Store(org, v)
	return v, nil
}

// Hold the version fence through the caller's commit. Load once per event
// batch, even when it contains many content and identity fields.
func (a *App) tenantVault(ctx context.Context, tx pgx.Tx, org string) (*contentVault, error) {
	if len(a.config.vaultRoot) == 0 {
		return a.config.vault, nil
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('milvago/v3/content/' || $1::text,0))`, org); err != nil {
		return nil, err
	}
	var expected uint32
	if err := tx.QueryRow(ctx, `SELECT content_key_version FROM organizations WHERE id=$1 AND id=nullif(current_setting('milvago.organization_id',true),'')::uuid`, org).Scan(&expected); err != nil || expected == 0 {
		return nil, errContentVault
	}
	records, err := readContentKeys(ctx, tx, org)
	if err != nil {
		return nil, err
	}
	if len(records) != int(expected) {
		return nil, errContentVault
	}
	v, err := loadContentVault(a.config.vaultRoot, records)
	if err != nil || v.active[org] != expected {
		return nil, errContentVault
	}
	return v, nil
}

func (a *App) sealTenant(ctx context.Context, tx pgx.Tx, org, purpose string, plain []byte) (string, error) {
	v, err := a.tenantVault(ctx, tx, org)
	if err != nil {
		return "", err
	}
	if v == nil {
		return a.sealShadow(org, purpose, plain)
	}
	return v.seal(org, purpose, plain)
}
func (a *App) sealTenantIdentity(ctx context.Context, tx pgx.Tx, org, purpose, value string) (string, error) {
	if value == "" {
		return "", nil
	}
	return a.sealTenant(ctx, tx, org, purpose, []byte(value))
}
