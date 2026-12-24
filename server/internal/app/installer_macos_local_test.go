//go:build linux

package app

import (
	"encoding/json"
	"testing"
	"time"
)

func TestLocalMacOSSingleDeviceTicket(t *testing.T) {
	f := newInstallerBootstrapFixture(t)
	release := macOSReleaseTestFixture(t)
	f.app.config.UpdatePublicKey = release.app.config.UpdatePublicKey
	f.app.config.AppURL = "https://localhost:4020"
	f.config.AppURL = f.app.config.AppURL
	if _, err := f.admin.Exec(t.Context(), "UPDATE app_config SET public_url=$1, public_url_confirmed=true WHERE singleton", f.config.AppURL); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.currentOIDC(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.owner.Name = f.app.cookieName("session")
	if _, err := f.admin.Exec(t.Context(), "UPDATE sessions SET mfa=false,mfa_verified_at=NULL WHERE token_hash=$1", hash(f.owner.Value)); err != nil {
		t.Fatal(err)
	}
	selectRelease := map[string]string{"version": release.document.Version, "sha256": release.document.SHA256}
	route := "/api/installer/macos/provision"
	issue := func(status int) InstallerProvision {
		t.Helper()
		w := f.call(t, "POST", route, selectRelease, f.owner, f.csrf, "")
		if w.Code != status {
			t.Fatalf("issuing ticket: HTTP %d, want %d", w.Code, status)
		}
		var p InstallerProvision
		if status == 200 && json.Unmarshal(w.Body.Bytes(), &p) != nil {
			t.Fatal("invalid provision response")
		}
		return p
	}
	issue(403)
	f.app.config.LocalMacOSEnrollment = true
	requireHTTP(t, f.call(t, "POST", route, selectRelease, f.owner, "", ""), 403)
	p := issue(200)
	if p.Platform != "macos" || p.Version != release.document.Version || time.Until(p.ExpiresAt) > 10*time.Minute || time.Until(p.ExpiresAt) <= 0 {
		t.Fatal("invalid ticket scope")
	}
	tx, err := tenantTx(t.Context(), f.admin, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	var durable, ticket []byte
	if err := tx.QueryRow(t.Context(), "SELECT secret_hash FROM installer_profiles WHERE organization_id=$1 AND platform IS NULL AND NOT revoked", f.org).Scan(&durable); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(t.Context(), "SELECT secret_hash FROM installer_profiles WHERE id=$1 AND secret_ciphertext='' AND max_uses=1", p.ProfileID).Scan(&ticket); err != nil {
		t.Fatal(err)
	}
	if string(durable) == string(ticket) || string(ticket) != string(hash(p.BootstrapToken)) {
		t.Fatal("expected a separate single-device credential")
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	body := installerRequest("133870dd-b986-485d-816c-edfed21244f1")
	check := func(status int) {
		t.Helper()
		w := f.call(t, "POST", "/v2/install", body, nil, "", p.BootstrapToken)
		if w.Code != status {
			t.Fatalf("install: HTTP %d, want %d", w.Code, status)
		}
	}
	check(401)
	body.Platform = "macos"
	check(401)
	body.Version = p.Version
	check(201)
	check(200)
	tx, err = tenantTx(t.Context(), f.admin, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	var parentUses int
	if err = tx.QueryRow(t.Context(), "SELECT uses FROM installer_profiles WHERE platform IS NULL AND NOT revoked AND organization_id=$1", f.org).Scan(&parentUses); err != nil || parentUses != 1 {
		t.Fatal("parent must charge exactly one enrollment", err)
	}
	if err = tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	body.InstallationID = "ef5b54e9-a14f-4093-83de-5282f4ee79cd"
	check(409)
	p = issue(200)
	body.InstallationID = "133870dd-b986-485d-816c-edfed21244f1"
	check(401) // A new ticket cannot recover a device enrolled with a different ticket.
	f.app.config.AppURL = "https://production.example"
	check(401)
	f.app.config.AppURL = "https://localhost:4020"
	f.app.config.LocalMacOSEnrollment = false
	check(401)
	f.app.config.LocalMacOSEnrollment = true
	tx, err = tenantTx(t.Context(), f.admin, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	if _, err := tx.Exec(t.Context(), "UPDATE settings SET require_mfa=true WHERE organization_id=$1", f.org); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	check(401)
	issue(403)
	tx, err = tenantTx(t.Context(), f.admin, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	if _, err = tx.Exec(t.Context(), "UPDATE settings SET require_mfa=false WHERE organization_id=$1", f.org); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(t.Context(), "UPDATE installer_profiles SET expires_at=clock_timestamp() WHERE id=$1", p.ProfileID); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	check(401)
	p = issue(200)
	tx, err = tenantTx(t.Context(), f.admin, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	if _, err = tx.Exec(t.Context(), "UPDATE installer_profiles SET revoked=true WHERE platform IS NULL AND organization_id=$1", f.org); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	check(401)
	issue(409)
}
