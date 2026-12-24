package app

import (
	"bytes"
	"context"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestManagedVault(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := context.Background()
	f.p.email = "admin@example.test"
	f.p.subject = "test-owner"
	f.loginOwner(t)
	org := f.session.Organization.ID
	device := f.testEnrollAndPolicy(t)
	var oldName, event string
	if err := f.admin.QueryRow(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity) VALUES($1,$2,gen_random_uuid(),now(),'prompt','example.ai','chrome','browser','observed',1,42,'unknown') RETURNING id`, org, device.ID).Scan(&event); err != nil {
		t.Fatal(err)
	}
	sealed, err := f.a.sealShadow(org, "event:"+device.ID+":"+event, []byte("synthetic event"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.admin.Exec(ctx, `INSERT INTO shadow_content(event_occurred_at,organization_id,device_id,event_id,encrypted,expires_at) VALUES(public.retained_event_time($1,$2,$3),$1,$2,$3,$4,now()+interval '1 hour')`, org, device.ID, event, []byte(sealed)); err != nil {
		t.Fatal(err)
	}
	var deployment []byte
	if err = f.admin.QueryRow(ctx, `SELECT secret_hash FROM installer_profiles WHERE organization_id=$1 AND platform IS NULL AND NOT revoked`, org).Scan(&deployment); err != nil {
		t.Fatal(err)
	}

	if err := f.admin.QueryRow(ctx, "SELECT hostname_ciphertext FROM devices WHERE id=$1", device.ID).Scan(&oldName); err != nil || !strings.HasPrefix(oldName, "v1.") {
		t.Fatal("missing legacy ciphertext", err)
	}
	c := f.config
	c.vaultRoot = bytes.Repeat([]byte{27}, 32)
	db, err := openFixtureDatabase(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a := &App{db: db, config: c}
	if _, err := OpenRuntimeDatabase(ctx, f.config); err == nil {
		t.Fatal("missing wrapping key accepted")
	}
	wrong := c
	wrong.vaultRoot = bytes.Repeat([]byte{28}, 32)
	if _, err := OpenRuntimeDatabase(ctx, wrong); err == nil {
		t.Fatal("wrong wrapping key accepted")
	}
	transact := func(fn func(pgx.Tx)) {
		t.Helper()
		tx, err := tenantTx(ctx, db, org)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		fn(tx)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	write := func(prefix string) string {
		t.Helper()
		var encoded string
		transact(func(tx pgx.Tx) {
			encoded, err = a.sealTenant(ctx, tx, org, "test:secret", []byte("synthetic-value"))
			if err != nil || !strings.HasPrefix(encoded, prefix) {
				t.Fatalf("write failed %v", err)
			}
		})
		return encoded
	}
	// Exercise the shared grouped and single heartbeat path with no spare
	// pool connection and no process cache, including after a key rotation.
	heartbeat := func(value, prefix string) {
		t.Helper()
		transact(func(tx pgx.Tx) {
			cold := &App{config: c}
			for round := 0; round < 2; round++ {
				if err := cold.persistDeviceHeartbeat(ctx, tx, org, device.ID, &value, nil, nil, nil, func(caps []string) []string { return caps }); err != nil {
					t.Fatal(err)
				}
			}
			var ciphertext string
			if err := tx.QueryRow(ctx, "SELECT os_user FROM devices WHERE organization_id=$1 AND id=$2", org, device.ID).Scan(&ciphertext); err != nil || !strings.HasPrefix(ciphertext, prefix) {
				t.Fatal("heartbeat identity is not sealed with the active key", err)
			}
		})
	}
	first := write("mv3.1.")
	heartbeat("synthetic-one", "mv3.1.")
	if err := prepareDiscoveryObservationDays(ctx, f.admin); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	page := []byte(strings.ReplaceAll(discoveryObservationFixture, "1730000000", strconv.FormatInt(now.Unix(), 10)))
	until := now.Add(time.Hour)
	transact(func(tx pgx.Tx) {
		ok, err := a.recordDiscoveryObservation(ctx, tx, org, device.ID, page, until)
		if !ok || err != nil {
			t.Fatal("vault discovery storage", err)
		}
	})
	var pageID, ciphertext string
	var digest []byte
	if err := f.admin.QueryRow(ctx, `SELECT r.id::text,r.fingerprint,o.private_ciphertext
 FROM public.discovery_observation_receipts r JOIN public.discovery_observations o
 USING(organization_id,device_id,scope,sequence,page) WHERE r.organization_id=$1 AND r.device_id=$2`, org, device.ID).Scan(&pageID, &digest, &ciphertext); err != nil || !strings.HasPrefix(ciphertext, "mv3.1.") || len(digest) != 32 {
		t.Fatal("discovery vault envelope", err)
	}
	f.a.config.vaultRoot = c.vaultRoot
	status := f.call("GET", "/api/privacy/vault", nil, f.sessionCookie, "", c.AppURL, "")
	requireHTTP(t, status, 200)
	if !strings.Contains(status.Body.String(), `"version":1`) {
		t.Fatal("missing vault status")
	}
	rotate := func(id string, version uint32, code int) {
		t.Helper()
		requireHTTP(t, f.call("POST", "/api/privacy/vault/rotate", map[string]any{"reason": "scheduled rotation", "organization_id": id, "version": version}, f.sessionCookie, f.session.CSRF, c.AppURL, ""), code)
	}
	if _, err = f.admin.Exec(ctx, "UPDATE sessions SET mfa=true,mfa_verified_at=now()-interval '6 minutes' WHERE token_hash=$1", hash(f.sessionCookie.Value)); err != nil {
		t.Fatal(err)
	}
	rotate(org, 1, 403)
	if _, err = f.admin.Exec(ctx, "UPDATE sessions SET mfa_verified_at=now() WHERE token_hash=$1", hash(f.sessionCookie.Value)); err != nil {
		t.Fatal(err)
	}
	rotate(org, 1, 409)
	if done, err := a.advanceVault(ctx, org, 1); err != nil || done {
		t.Fatal("initial partial batch", err)
	}
	a = &App{db: db, config: c}
	migrate := func() {
		t.Helper()
		for i := 0; i < 60; i++ {
			done, err := a.advanceVault(ctx, org, 1)
			if err != nil {
				t.Fatalf("page %d: %v", i, err)
			}
			if done {
				return
			}
		}
		t.Fatal("migration never completed")
	}
	migrate()
	checkName := func(prefix string) {
		var name string
		err := f.admin.QueryRow(ctx, "SELECT hostname_ciphertext FROM devices WHERE id=$1", device.ID).Scan(&name)
		if err != nil || !strings.HasPrefix(name, prefix) {
			t.Fatal("device not migrated", err)
		}
		plain, err := a.openShadow(org, "device-name:"+device.ID, name)
		if err != nil || string(plain) != "test-workstation" {
			t.Fatal("device name changed", err)
		}
	}
	checkName("mv3.1.")
	if _, err = a.openShadow(org, "test:secret", first); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, db, org)
	if err != nil {
		t.Fatal(err)
	}
	if err = rotateContentKey(ctx, tx, c.vaultRoot, org, 1); err != nil {
		t.Fatal(err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	write("mv3.1.")
	transact(func(tx pgx.Tx) {
		if err = rotateContentKey(ctx, tx, c.vaultRoot, org, 1); err != nil {
			t.Fatal(err)
		}
		if err = rotateContentKey(ctx, tx, c.vaultRoot, org, 1); err == nil {
			t.Fatal("stale rotation accepted")
		}
	})
	second := write("mv3.2.")
	heartbeat("synthetic-two", "mv3.2.")
	// Private storage is owner-only. A rotation must not be reported
	// complete while the discovery page still uses the previous version.
	for i := 0; i < 60; i++ {
		done, err := a.advanceVault(ctx, org, 1)
		if err == errDiscoveryRewrapPending {
			break
		}
		if done || err != nil || i == 59 {
			t.Fatal("missing discovery migration gate", err)
		}
	}
	if err = migrateDiscoveryVault(ctx, db, c); err == nil {
		t.Fatal("runtime rewrote owner-only discovery rows")
	}
	if err = migrateDiscoveryVault(ctx, f.admin, c); err != nil {
		t.Fatal(err)
	}
	if err = f.admin.QueryRow(ctx, `SELECT private_ciphertext FROM public.discovery_observations WHERE organization_id=$1 AND id=$2`, org, pageID).Scan(&ciphertext); err != nil || !strings.HasPrefix(ciphertext, "mv3.2.") {
		t.Fatal("discovery rewrap", err)
	}
	migrate()
	checkName("mv3.2.")
	if decoded, err := a.openDiscoveryObservation(now, org, device.ID, pageID, until, [32]byte(digest), ciphertext); err != nil || !bytes.Equal(decoded, page) {
		t.Fatal("discovery page lost after rotation", err)
	}
	if _, err := a.openDiscoveryObservation(until, org, device.ID, pageID, until, [32]byte(digest), ciphertext); err == nil {
		t.Fatal("expired discovery page disclosed")
	}
	var saved []byte
	if err = f.admin.QueryRow(ctx, `SELECT secret_hash FROM installer_profiles WHERE organization_id=$1 AND platform IS NULL AND NOT revoked`, org).Scan(&saved); err != nil || !bytes.Equal(saved, deployment) {
		t.Fatal("deployment credential changed", err)
	}
	other := "11111111-1111-4111-8111-111111111111"
	tx, err = tenantTx(ctx, db, other)
	if err != nil {
		t.Fatal(err)
	}
	records, err := readContentKeys(ctx, tx, org)
	tx.Rollback(ctx)
	if err != nil || len(records) != 0 {
		t.Fatal("key records escaped tenant RLS", err)
	}
	rotate(other, 2, 409)
	rotate(org, 2, 200)
	rotate(org, 2, 409)
	var count int
	if err = f.admin.QueryRow(ctx, `SELECT count(*) FROM audit WHERE organization_id=$1 AND action='privacy.content_key.rotated' AND details->>'version'='3'`, org).Scan(&count); err != nil || count != 1 {
		t.Fatal("missing or duplicate audit", err, count)
	}
	reopened, err := openFixtureDatabase(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if err = f.admin.QueryRow(ctx, `SELECT private_ciphertext FROM public.discovery_observations WHERE organization_id=$1 AND id=$2`, org, pageID).Scan(&ciphertext); err != nil || !strings.HasPrefix(ciphertext, "mv3.3.") {
		t.Fatal("startup discovery migration", err)
	}
	if decoded, err := (&App{config: Config{vaultRoot: c.vaultRoot}, db: reopened}).openDiscoveryObservation(now, org, device.ID, pageID, until, [32]byte(digest), ciphertext); err != nil || !bytes.Equal(decoded, page) {
		t.Fatal("discovery content after startup", err)
	}
	restored := &App{db: reopened, config: c}
	for _, text := range []string{first, second} {
		plain, err := restored.openShadow(org, "test:secret", text)
		if err != nil || string(plain) != "synthetic-value" {
			t.Fatal("key history lost", err)
		}
		if _, err = restored.openShadow(other, "test:secret", text); err == nil {
			t.Fatal("foreign key accepted")
		}
	}
}

// Use an independent database restored from the synthetic TestManagedVault
// snapshot. Require the previous wrapped keys, without legacy content roots.
func TestVaultRestore(t *testing.T) {
	raw := os.Getenv("TEST_VAULT_RESTORE_URL")
	if raw == "" {
		t.Skip("requires a restored synthetic milvago_restore database")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Path != "/milvago_restore" {
		t.Fatal("expected disposable restore database")
	}
	ctx := t.Context()
	c := Config{DatabaseURL: raw, RuntimeRole: "milvago_runtime", vaultRoot: bytes.Repeat([]byte{27}, 32)}
	db, err := OpenRuntimeDatabase(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var org string
	if err = db.QueryRow(ctx, "SELECT id FROM organizations WHERE content_key_version=3").Scan(&org); err != nil {
		t.Fatal(err)
	}
	a := &App{db: db, config: c}
	tx, err := tenantTx(ctx, db, org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var digest, content []byte
	var wrapped, device, event string
	var count int
	if err = tx.QueryRow(ctx, "SELECT count(*) OVER(),secret_hash,secret_ciphertext FROM installer_profiles WHERE organization_id=$1 AND platform IS NULL AND NOT revoked", org).Scan(&count, &digest, &wrapped); err != nil || count != 1 {
		t.Fatal("deployment key count", count, err)
	}
	if err = tx.QueryRow(ctx, "SELECT device_id,event_id,encrypted FROM shadow_content WHERE organization_id=$1", org).Scan(&device, &event, &content); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	secret, err := a.openShadow(org, "deployment-key:"+org, wrapped)
	if err != nil || !bytes.Equal(hash(string(secret)), digest) {
		t.Fatal("deployment key unavailable after restore", err)
	}
	check := func() {
		plain, err := a.openShadow(org, "event:"+device+":"+event, string(content))
		if err != nil || string(plain) != "synthetic event" {
			t.Fatal("event unavailable after restore", err)
		}
	}
	check()
	if err = a.advanceVaultFleet(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err = tenantTx(ctx, db, org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = tx.QueryRow(ctx, "SELECT encrypted FROM shadow_content WHERE device_id=$1 AND event_id=$2", device, event).Scan(&content); err != nil || !bytes.HasPrefix(content, []byte("mv3.3.")) {
		t.Fatal("migration after restore", err)
	}
	check()
}
