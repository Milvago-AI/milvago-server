package app

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// These tests run in separate processes on independent disposable clusters.
// A backup taken mid-migration must be sufficient to continue without a cursor.
func vaultHistorySize(t *testing.T) int {
	t.Helper()
	raw := os.Getenv("MILVAGO_TEST_VAULT_HISTORY")
	if raw == "" {
		t.Skip("requires the isolated discovery vault restore fixture")
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 2*discoveryVaultBatch+1 || n > 32769 {
		t.Fatal("invalid synthetic history size")
	}
	return n
}

func vaultHistoryURL(t *testing.T, name, database, role string) string {
	t.Helper()
	raw := os.Getenv(name)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "postgres" || u.User == nil || u.User.Username() != role || u.Host != "127.0.0.1:5432" || u.Path != "/"+database || u.RawQuery != "sslmode=disable" || u.Fragment != "" {
		t.Fatal("expected a disposable loopback database for", name)
	}
	return raw
}

func vaultHistoryPage(i int, at time.Time) []byte {
	text := strings.Replace(discoveryObservationFixture, "1730000000", strconv.FormatInt(at.Unix(), 10), 1)
	text = strings.Replace(text, `"sequence":42`, `"sequence":`+strconv.Itoa(i), 1)
	return []byte(strings.Replace(text, "private-host", "synthetic-host-"+strconv.Itoa(i), 1))
}

const vaultHistoryLifetime = 4*24*time.Hour + 123456*time.Microsecond

func TestDiscoveryVaultSnapshot(t *testing.T) {
	n := vaultHistorySize(t)
	vaultHistoryURL(t, "TEST_DATABASE_URL", "milvago_test", "milvago_runtime")
	vaultHistoryURL(t, "TEST_MIGRATION_DATABASE_URL", "milvago_test", "milvago_migration")
	f := newSecurityFixture(t)
	ctx := t.Context()
	f.loginOwner(t)
	org := f.session.Organization.ID
	device := f.testEnrollAndPolicy(t)
	if err := prepareDiscoveryObservationDays(ctx, f.admin); err != nil {
		t.Fatal(err)
	}
	// Equal timestamps exercise the secondary cursor fields across three partitions.
	base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	start := time.Now()
	for first := 1; first <= n+2; first += 64 {
		func() {
			tx, err := tenantTx(ctx, f.db, org)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			for i := first; i < first+64 && i <= n+2; i++ {
				at := base.AddDate(0, 0, -(i % 3))
				ok, err := f.a.recordDiscoveryObservation(ctx, tx, org, device.ID, vaultHistoryPage(i, at), at.Add(vaultHistoryLifetime))
				if err != nil || !ok {
					t.Fatal("admission", i, err)
				}
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}()
	}
	t.Log("legacy admissions", n+2, "elapsed", time.Since(start))
	c := f.config
	c.vaultRoot = bytes.Repeat([]byte{27}, 32)
	tx, err := tenantTx(ctx, f.admin, org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	// Retain a marker for an erasure and one expired envelope awaiting cleanup.
	tag, err := tx.Exec(ctx, `UPDATE public.discovery_observations SET private_ciphertext='',subject_id=NULL WHERE organization_id=$1 AND sequence=1`, org)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("erasure", err)
	}
	tag, err = tx.Exec(ctx, `UPDATE public.discovery_observations SET private_until=occurred_at+interval '1 second' WHERE organization_id=$1 AND sequence=2`, org)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("expiry", err)
	}
	if err = initializeVault(ctx, tx, c, pgx.Identifier{c.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var cursor discoveryObservationCursor
	start = time.Now()
	for i := 0; i < n/(2*discoveryVaultBatch); i++ {
		cursor, err = migrateDiscoveryVaultPage(ctx, f.admin, c, org, cursor)
		if err != nil || !cursor.Set {
			t.Fatal("checkpoint", i, err)
		}
	}
	t.Log("committed before backup", n/(2*discoveryVaultBatch)*discoveryVaultBatch, "elapsed", time.Since(start))
}

func checkVaultHistory(t *testing.T, owner *pgxpool.Pool, a *App, org string, n, version, wrapped, audits, expectedTotal int) {
	t.Helper()
	ctx := t.Context()
	tx, e := tenantTx(ctx, owner, org)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback(ctx)
	var migrated, entries, receipts, observations int
	if e = tx.QueryRow(ctx, `SELECT migrated,
 (SELECT count(*) FROM discovery_observation_receipts WHERE organization_id=$1),
 (SELECT count(*) FROM discovery_observations WHERE organization_id=$1),
 (SELECT count(*) FROM audit
 WHERE organization_id=$1 AND action='vault.discovery.rewrapped')
 FROM content_vault_progress WHERE organization_id=$1 AND version=$2`, org, version).Scan(&migrated, &receipts, &observations, &entries); e != nil || migrated != expectedTotal || entries != audits || receipts != n+2 || observations != n+2 {
		t.Fatal("progress", migrated, entries, receipts, observations, e)
	}
	v, e := a.tenantVault(ctx, tx, org)
	if e != nil || v == nil || int(v.active[org]) != version {
		t.Fatal("active content key", e)
	}
	reader := &App{config: Config{vault: v}}
	if wrapped < n {
		reader.config.ContentKeys = testContentKeys()
	}
	rows, e := tx.Query(ctx, `SELECT d.sequence,d.device_id,d.id,d.occurred_at,d.private_until,d.private_ciphertext,r.fingerprint
  FROM public.discovery_observations d JOIN public.discovery_observation_receipts r
  USING(organization_id,device_id,scope,sequence,page,pages,id,occurred_at,admitted_xid)
  WHERE d.organization_id=$1 ORDER BY d.sequence`, org)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	now := time.Now()
	seen, current := 0, 0
	days := map[int64]bool{}
	for rows.Next() {
		var i int
		var device, id, sealed string
		var digest []byte
		var at, until time.Time
		if e = rows.Scan(&i, &device, &id, &at, &until, &sealed, &digest); e != nil || len(digest) != 32 || i != seen+1 {
			t.Fatal("receipt sequence", seen, e)
		}
		seen++
		days[at.UTC().Truncate(24*time.Hour).Unix()] = true
		switch i {
		case 1:
			if sealed != "" || !until.Equal(at.Add(vaultHistoryLifetime)) {
				t.Fatal("erased observation restored")
			}
			continue
		case 2:
			if !strings.HasPrefix(sealed, "v1.") || !until.Equal(at.Add(time.Second)) || !until.Before(now) {
				t.Fatal("expired observation changed")
			}
			continue
		}
		if strings.HasPrefix(sealed, vaultPrefix+strconv.Itoa(version)+".") {
			current++
		} else if !strings.HasPrefix(sealed, "v1.") {
			t.Fatal("unexpected envelope", i)
		}
		if !until.Equal(at.Add(vaultHistoryLifetime)) {
			t.Fatal("deadline changed", i)
		}
		body, e := reader.openDiscoveryObservation(now, org, device, id, until, [32]byte(digest), sealed)
		same := bytes.Equal(body, vaultHistoryPage(i, at))
		clear(body)
		if e != nil || !same {
			t.Fatal("observation mismatch", i)
		}
	}
	if rows.Err() != nil || seen != n+2 || current != wrapped || len(days) != 3 {
		t.Fatal("history", seen, current, len(days), rows.Err())
	}
	t.Log("checked", seen, "receipts, active version", version, "wrapped", current, "audit entries", entries)
}

// The runtime can operate the tenant's vault but may not read the private
// observations or their receipts directly, even on a freshly restored leaf.
func checkVaultHistoryAccess(t *testing.T, db *pgxpool.Pool) {
	t.Helper()
	var ok bool
	err := db.QueryRow(t.Context(), `WITH relations AS (
 SELECT relid FROM pg_partition_tree('public.discovery_observations')
 UNION ALL SELECT relid FROM pg_partition_tree('public.discovery_observation_receipts')
 )
 SELECT current_user='milvago_runtime' AND count(*)>2 AND bool_and(
 c.relrowsecurity AND c.relforcerowsecurity AND
 NOT has_table_privilege(c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN') AND
 NOT has_any_column_privilege(c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
 FROM relations JOIN pg_class c ON c.oid=relid`).Scan(&ok)
	if err != nil || !ok {
		t.Fatal("restored private storage privileges", err)
	}
	t.Log("verified restored runtime privileges and row security on private storage")
}

func vaultHistoryDeployment(t *testing.T, a *App, org, prefix string) []byte {
	t.Helper()
	ctx := t.Context()
	tx, err := tenantTx(ctx, a.db, org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var count int
	var digest []byte
	var sealed string
	err = tx.QueryRow(ctx, `SELECT count(*) OVER(),secret_hash,secret_ciphertext
 FROM installer_profiles WHERE organization_id=$1 AND platform IS NULL AND NOT revoked`, org).Scan(&count, &digest, &sealed)
	if err != nil || count != 1 || !strings.HasPrefix(sealed, prefix) {
		t.Fatal("expected one deployment credential", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	plain, err := a.openShadow(org, "deployment-key:"+org, sealed)
	defer clear(plain)
	if err != nil || !bytes.Equal(hash(string(plain)), digest) {
		t.Fatal("deployment credential unavailable")
	}
	return digest
}

func TestDiscoveryVaultResume(t *testing.T) {
	n := vaultHistorySize(t)
	ctx := t.Context()
	raw := vaultHistoryURL(t, "TEST_VAULT_RESTORE_URL", "milvago_restore", "milvago_runtime")
	admin := vaultHistoryURL(t, "TEST_VAULT_RESTORE_OWNER_URL", "milvago_restore", "milvago_migration")
	c := Config{DatabaseURL: raw, RuntimeRole: "milvago_runtime", MigrationURL: admin, ContentKeys: testContentKeys(), ContentVersion: 1, vaultRoot: bytes.Repeat([]byte{27}, 32)}
	owner, err := pgxpool.New(ctx, admin)
	if err != nil {
		t.Fatal("opening restore owner")
	}
	defer owner.Close()
	db, err := OpenRuntimeDatabase(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var org string
	if err = db.QueryRow(ctx, `SELECT id FROM organizations WHERE content_key_version=1`).Scan(&org); err != nil {
		t.Fatal(err)
	}
	a := &App{db: db, config: c}
	checkVaultHistoryAccess(t, db)
	deployment := vaultHistoryDeployment(t, a, org, "v1.")
	pages := (n + discoveryVaultBatch - 1) / discoveryVaultBatch
	checkpoint := n / (2 * discoveryVaultBatch)
	checkVaultHistory(t, owner, a, org, n, 1, checkpoint*discoveryVaultBatch, checkpoint, checkpoint*discoveryVaultBatch)
	for version := 1; version <= 2; version++ {
		start := time.Now()
		if err = migrateDiscoveryVault(ctx, owner, c); err != nil {
			t.Fatal("owner migration", err)
		}
		t.Log("owner migration version", version, "elapsed", time.Since(start))
		if err = migrateDiscoveryVault(ctx, owner, c); err != nil {
			t.Fatal("repeat", err)
		}
		checkVaultHistory(t, owner, a, org, n, version, n, version*pages, n)
		for step := 0; ; step++ {
			if step > len(vaultColumns)+3 {
				t.Fatal("incomplete general migration")
			}
			done, e := a.advanceVault(ctx, org, 100)
			if e != nil {
				t.Fatal(e)
			}
			if done {
				break
			}
		}
		if !bytes.Equal(deployment, vaultHistoryDeployment(t, a, org, vaultPrefix+strconv.Itoa(version)+".")) {
			t.Fatal("deployment credential changed")
		}
		t.Log("verified one unchanged deployment credential after content migration", version)
		if version == 1 {
			tx, e := tenantTx(ctx, db, org)
			if e != nil {
				t.Fatal(e)
			}
			defer tx.Rollback(ctx)
			if e = rotateContentKey(ctx, tx, c.vaultRoot, org, 1); e != nil {
				t.Fatal(e)
			}
			if e = tx.Commit(ctx); e != nil {
				t.Fatal(e)
			}
			c.ContentKeys = nil
			a = &App{db: db, config: c}
		}
	}
	total := vaultHistoryProgress(t, a, org, n)
	if total != n+int(a.crypto.vaultRewrapped.Load()) {
		t.Fatal("general migration metric differs from committed progress")
	}
	t.Log("vault-history-binding", vaultHistoryBinding(org, deployment, total))
}

// The same counter covers both discovery and the general vault columns.
// Compare its exact final value across dumps, including both completion events.
func vaultHistoryProgress(t *testing.T, a *App, org string, n int) int {
	t.Helper()
	ctx := t.Context()
	tx, err := tenantTx(ctx, a.db, org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var total, completions int
	err = tx.QueryRow(ctx, `SELECT migrated, (SELECT count(*) FROM audit
 WHERE organization_id=$1 AND action='vault.migration.complete')
 FROM content_vault_progress WHERE organization_id=$1 AND version=2
 AND phase=$2 AND first_id IS NULL AND second_id IS NULL AND completed_at IS NOT NULL`, org, len(vaultColumns)).Scan(&total, &completions)
	if err != nil || total <= n || completions != 2 {
		t.Fatal("incomplete general migration", total, completions, err)
	}
	t.Log("completed vault migration", total, "including", n, "active discovery records")
	return total
}

// Bind the two processes without exporting the test credential or its stored hash.
func vaultHistoryBinding(org string, digest []byte, total int) string {
	return fmt.Sprintf("%x", sha256.Sum256(append([]byte("milvago/history/v1/"+org+"/"+strconv.Itoa(total)+"/"), digest...)))
}

// A second dump is taken after rotation. Start without cached keys or legacy
// content keys on a fresh PostgreSQL instance and verify the full history.
func TestDiscoveryVaultColdRestore(t *testing.T) {
	n := vaultHistorySize(t)
	ctx := t.Context()
	raw := vaultHistoryURL(t, "TEST_VAULT_COLD_URL", "milvago_cold", "milvago_runtime")
	admin := vaultHistoryURL(t, "TEST_VAULT_COLD_OWNER_URL", "milvago_cold", "milvago_migration")
	binding := os.Getenv("MILVAGO_TEST_VAULT_BINDING")
	if len(binding) != 64 || strings.Trim(binding, "0123456789abcdef") != "" {
		t.Fatal("missing or malformed test binding")
	}
	c := Config{DatabaseURL: raw, RuntimeRole: "milvago_runtime", vaultRoot: bytes.Repeat([]byte{27}, 32)}
	// The presence of the historical keys must not enable an earlier format
	// when the vault root is absent or does not match the backup.
	for _, root := range [][]byte{nil, bytes.Repeat([]byte{28}, 32)} {
		invalid := c
		invalid.ContentKeys = testContentKeys()
		invalid.ContentVersion = 1
		invalid.vaultRoot = root
		rejected, err := OpenRuntimeDatabase(ctx, invalid)
		if rejected != nil {
			rejected.Close()
			t.Fatal("restore opened without the correct root")
		}
		if !errors.Is(err, errContentVault) {
			t.Fatal("expected a vault rejection on startup")
		}
	}
	t.Log("missing and different vault roots rejected")
	db, err := OpenRuntimeDatabase(ctx, c)
	if err != nil {
		t.Fatal("opening cold restore")
	}
	defer db.Close()
	checkVaultHistoryAccess(t, db)
	var org string
	if err = db.QueryRow(ctx, `SELECT id FROM organizations WHERE content_key_version=2`).Scan(&org); err != nil {
		t.Fatal("active organization after rotation")
	}
	a := &App{db: db, config: c}
	digest := vaultHistoryDeployment(t, a, org, vaultPrefix+"2.")
	total := vaultHistoryProgress(t, a, org, n)
	if vaultHistoryBinding(org, digest, total) != binding {
		t.Fatal("organization, progress or deployment credential changed on cold restore")
	}
	owner, err := pgxpool.New(ctx, admin)
	if err != nil {
		t.Fatal("opening cold restore owner")
	}
	defer owner.Close()
	pages := (n + discoveryVaultBatch - 1) / discoveryVaultBatch
	checkVaultHistory(t, owner, a, org, n, 2, n, 2*pages, total)
	if err = migrateDiscoveryVault(ctx, owner, c); err != nil {
		t.Fatal("cold migration replay", err)
	}
	checkVaultHistory(t, owner, a, org, n, 2, n, 2*pages, total)
	if done, err := a.advanceVault(ctx, org, 100); err != nil || !done || a.crypto.vaultRewrapped.Load() != 0 || vaultHistoryProgress(t, a, org, n) != total {
		t.Fatal("general migration replay", err)
	}
	t.Log("deployment binding preserved after cold restore without legacy keys")
}
