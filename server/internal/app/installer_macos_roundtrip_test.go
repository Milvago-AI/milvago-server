//go:build linux

package app

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Exercise both entry points of the release tool using a disposable signing key.
func prepareRoundTripManifest(t *testing.T, release *macOSReleaseFixture) {
	t.Helper()
	tool := filepath.Join(t.TempDir(), "manifest")
	if err := exec.CommandContext(t.Context(), "go", "build", "-o", tool, "../../cmd/macos-installer-manifest").Run(); err != nil {
		t.Fatal("could not build the offline release tool", err)
	}
	arguments := []string{"-edition", Edition, "-version", release.document.Version, "-sha256", release.document.SHA256,
		"-expires", release.document.ExpiresAt.Format(time.RFC3339Nano)}
	invoke := func(mode string, extra ...string) []byte {
		t.Helper()
		args := append([]string{mode}, arguments...)
		cmd := exec.CommandContext(t.Context(), tool, append(args, extra...)...)
		cmd.Stdin = bytes.NewReader(release.data)
		output, err := cmd.Output()
		if err != nil {
			t.Fatalf("offline release tool failed at %s: %v", mode, err)
		}
		return output
	}
	signature := ed25519.Sign(release.key, invoke("prepare"))
	manifest := invoke("seal", "-public-key", base64.StdEncoding.EncodeToString(release.app.config.UpdatePublicKey),
		"-signature", base64.StdEncoding.EncodeToString(signature))
	if err := os.WriteFile(release.index(), manifest, 0600); err != nil {
		t.Fatal(err)
	}
}

// Exercise the same authenticated download and fleet APIs used by the console with a
// disposable tenant. A test client submits the installation request on behalf of a Mac.
func TestMacOSPackageEnrollmentRoundTrip(t *testing.T) {
	f := newInstallerBootstrapFixture(t)
	f.platform = "macos"
	f.setApproval(t, "automatic")
	release := macOSReleaseTestFixture(t)
	if path := os.Getenv("MILVAGO_TEST_MACOS_PKG"); path != "" {
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		release.data, err = io.ReadAll(io.LimitReader(file, 8*1024*1024+1))
		if err != nil || len(release.data) > 8*1024*1024 || !bytes.HasPrefix(release.data, []byte("xar!")) {
			t.Fatal("expected small flat Apple transport-test package")
		}
		digest := sha256.Sum256(release.data)
		release.document.SHA256 = hex.EncodeToString(digest[:])
		release.document.Size = int64(len(release.data))
		if err := os.WriteFile(release.artifact(), release.data, 0600); err != nil {
			t.Fatal(err)
		}
		prepareRoundTripManifest(t, release)
	}
	if err := os.Rename(release.index(), filepath.Join(release.directory, Edition+"-macos-current-source.json")); err != nil {
		t.Fatal(err)
	}
	f.app.config.UpdatePublicKey = release.app.config.UpdatePublicKey
	server := httptest.NewTLSServer(f.app.Handler())
	defer server.Close()
	if _, err := f.admin.Exec(t.Context(), "UPDATE app_config SET public_url=$1,public_url_confirmed=true WHERE singleton", server.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.currentOIDC(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.owner.Name = f.app.cookieName("session")
	// Never print response bodies or HTTP headers: both may contain credentials.
	call := func(method, path string, cookie *http.Cookie, csrf, bearer string, body []byte, status int) ([]byte, http.Header) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, server.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if cookie != nil {
			req.AddCookie(cookie)
			req.Header.Set("Origin", server.URL)
			req.Header.Set("X-CSRF-Token", csrf)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 9*1024*1024))
		if err != nil || resp.StatusCode != status {
			t.Fatalf("%s %s returned %d, expected %d; body read error: %v", method, path, resp.StatusCode, status, err)
		}
		return raw, resp.Header
	}
	const route = "/api/installer/macos/package"
	freshness := func(fresh bool) {
		t.Helper()
		tag, err := f.admin.Exec(t.Context(), "UPDATE sessions SET mfa_verified_at=CASE WHEN $2 THEN clock_timestamp() ELSE clock_timestamp()-interval '10 minutes' END WHERE token_hash=$1", hash(f.owner.Value), fresh)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("could not set test session freshness", err)
		}
	}
	freshness(false)
	const standalone = "/api/installer/macos/standalone"
	call("GET", standalone, nil, "", "", nil, 401)
	pkg, pkgHeader := call("GET", standalone, f.owner, f.csrf, "", nil, 200)
	if !bytes.Equal(pkg, release.data) || pkgHeader.Get("Content-Type") != "application/octet-stream" {
		t.Fatal("standalone delivery must contain exactly the signed PKG")
	}
	call("POST", route, f.owner, f.csrf, "", nil, 403)
	freshness(true)
	call("POST", route, f.owner, "", "", nil, 403)
	raw, header := call("POST", route, f.owner, f.csrf, "", nil, 200)
	if header.Get("Content-Type") != "application/zip" || header.Get("X-Milvago-Installer-SHA256") != release.document.SHA256 {
		t.Fatal("unexpected download headers")
	}
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil || len(z.File) != 2 {
		t.Fatal("invalid ZIP")
	}
	var provision InstallerProvision
	seen := make(map[string]bool)
	for _, entry := range z.File {
		if seen[entry.Name] || entry.UncompressedSize64 > 8<<20 {
			t.Fatal("duplicate or oversized ZIP entry")
		}
		seen[entry.Name] = true
		rc, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(rc, (8<<20)+1))
		if rc.Close() != nil || err != nil || uint64(len(data)) != entry.UncompressedSize64 {
			t.Fatal("invalid entry")
		}
		switch entry.Name {
		case "milvago-macos-installer.pkg":
			if !bytes.Equal(data, release.data) {
				t.Fatal("package changed in transit")
			}
		case "milvago-provision.json":
			if json.Unmarshal(data, &provision) != nil {
				t.Fatal("invalid provisioning file")
			}
		default:
			t.Fatal("unexpected ZIP entry")
		}
	}
	if provision.ServerURL != server.URL || provision.Edition != Edition || provision.Platform != "macos" || provision.Version != release.document.Version || len(provision.BootstrapToken) != 43 {
		t.Fatal("wrong provision")
	}
	body := f.request("33333333-1111-4111-8111-111111111111")
	body.Version = provision.Version
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = call("POST", "/v2/install", nil, "", provision.BootstrapToken, payload, 201)
	var installed struct {
		ID         string `json:"device_id"`
		Credential string `json:"credential"`
	}
	if json.Unmarshal(raw, &installed) != nil || !uuidPattern.MatchString(installed.ID) || installed.Credential == "" {
		t.Fatal("invalid installation response")
	}
	raw, _ = call("GET", "/v2/policy", nil, "", installed.Credential, nil, 200)
	var policy struct{ Payload, Signature []byte }
	policyKey, err := base64.StdEncoding.DecodeString(provision.PolicyPublicKey)
	if err != nil || len(policyKey) != ed25519.PublicKeySize || json.Unmarshal(raw, &policy) != nil ||
		!json.Valid(policy.Payload) || !ed25519.Verify(policyKey, policy.Payload, policy.Signature) {
		t.Fatal("policy signature does not match the organization key in the ZIP")
	}
	// The package installer and the newly started service independently fetch
	// both documents before the installer asks the service to prove readiness.
	getSigned := func(route string) []byte {
		t.Helper()
		response, _ := call("GET", route, nil, "", installed.Credential, nil, 200)
		var envelope struct{ Payload, Signature []byte }
		if json.Unmarshal(response, &envelope) != nil || !ed25519.Verify(policyKey, envelope.Payload, envelope.Signature) {
			t.Fatal("invalid document signature for", route)
		}
		return envelope.Payload
	}
	initialPolicy := getSigned("/v4/policy")
	initialCatalog := getSigned("/v3/detection-catalog")
	if !bytes.Equal(initialPolicy, getSigned("/v4/policy")) || !bytes.Equal(initialCatalog, getSigned("/v3/detection-catalog")) {
		t.Fatal("unchanged bootstrap document was reissued during startup")
	}
	call("POST", "/v2/heartbeat", nil, "", installed.Credential, []byte(`{"version":"`+body.Version+`","dlp_engine":3,"discovery_engine":1}`), 200)
	if bytes.Equal(initialPolicy, getSigned("/v4/policy")) || !bytes.Equal(initialCatalog, getSigned("/v3/detection-catalog")) {
		t.Fatal("changed capabilities must update policy immediately and retain the independent catalogue")
	}
	// Exercise the exact expiry with a transaction in the disposable test tenant.
	req := httptest.NewRequest("GET", "/v4/policy", nil)
	req.Header.Set("Authorization", "Bearer "+installed.Credential)
	tx, org, id, err := f.app.deviceTx(req)
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer tx.Rollback(t.Context())
		base := time.Now().UTC()
		fields := map[string]any{"revision": 731}
		timestamp := func(at time.Time) time.Time {
			t.Helper()
			issued, err := installerDocumentTime(t.Context(), tx, org, id, "policy_v4", fields, at)
			if err != nil {
				t.Fatal(err)
			}
			return issued
		}
		if !timestamp(base).Equal(base) || !timestamp(base.Add(2*time.Minute-time.Nanosecond)).Equal(base) {
			t.Fatal("document changed before the renewal boundary")
		}
		expiry := base.Add(2*time.Minute)
		if !timestamp(expiry).Equal(expiry) || !timestamp(base).Equal(base) {
			t.Fatal("expired or future issuance was reused")
		}
	}()
	raw, _ = call("GET", "/api/devices?device_id="+installed.ID, f.owner, f.csrf, "", nil, 200)
	var fleet struct {
		Items []struct{ ID, Hostname, Platform, Version, Status string }
	}
	if json.Unmarshal(raw, &fleet) != nil || len(fleet.Items) != 1 {
		t.Fatal("registered device missing in the fleet")
	}
	device := fleet.Items[0]
	if device.ID != installed.ID || device.Platform != "macos" || device.Version != body.Version || device.Hostname != body.Hostname || device.Status != "approved" {
		t.Fatalf("unexpected fleet data for synthetic device: %+v", device)
	}
}
