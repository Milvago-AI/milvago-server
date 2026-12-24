package app

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPublisherConfigRequiresTrust(t *testing.T) {
	clearRuntimeConfig(t)
	t.Setenv("MILVAGO_INSTALLER_DIRECTORY", t.TempDir())
	if loadTrustConfig(&Config{channel: &hybridRuntime{}}) == nil {
		t.Fatal("hybrid installer directory without publisher")
	}
	if err := loadTrustConfig(&Config{}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MILVAGO_PREVIOUS_UPDATE_PUBLIC_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if loadTrustConfig(&Config{}) == nil {
		t.Fatal("unbound predecessor")
	}
}

func TestPublisherConfigSeparatesPolicyKeys(t *testing.T) {
	mk := func(org string) *policyIssuer {
		seed := [32]byte{71}
		k, err := newPolicyIssuer(org, "test", seed[:])
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	tenant, offline := mk("tenant"), mk("offline")
	cfg := Config{publisherV2: &publisherTrust{classic: offline.durable.Public().(ed25519.PublicKey), pq: offline.slh.PublicKey()},
		signedPolicies: map[string]*policyIssuer{"tenant": tenant}}
	if cfg.checkPublisherSeparation() != nil {
		t.Fatal("unrelated signer refused")
	}
	cfg.SigningKey = offline.durable
	if cfg.checkPublisherSeparation() == nil {
		t.Fatal("shared organization key accepted")
	}
	cfg.SigningKey = nil
	cfg.previousUpdateKey = tenant.online.Public().(ed25519.PublicKey)
	if cfg.checkPublisherSeparation() == nil {
		t.Fatal("shared predecessor accepted")
	}
	cfg.previousUpdateKey = nil
	cfg.UpdatePublicKey = tenant.durable.Public().(ed25519.PublicKey)
	if cfg.checkPublisherSeparation() == nil {
		t.Fatal("shared release key accepted")
	}
	cfg.UpdatePublicKey = nil
	cfg.publisherV2.pq = tenant.slh.PublicKey()
	if cfg.checkPublisherSeparation() == nil {
		t.Fatal("shared SLH signer accepted")
	}
}

func TestPublisherRotationTarget(t *testing.T) {
	active, _, _ := ed25519.GenerateKey(nil)
	previous, key, _ := ed25519.GenerateKey(nil)
	cfg := Config{previousUpdateKey: previous, UpdatePublicKey: active, publisherV2: &publisherTrust{}}
	now := time.Now().UTC()
	next := base64.StdEncoding.EncodeToString(active)
	valid := "{\"next_public_key\":\"" + next + "\",\"expires_at\":\"" + now.Add(time.Hour).Format(time.RFC3339Nano) + "\"}"
	for i, raw := range []string{valid, strings.Replace(valid, next, base64.StdEncoding.EncodeToString(previous), 1), strings.Replace(valid, "{", "{\"extra\":1,", 1), strings.Replace(valid, "{", "{\"expires_at\":false,", 1), strings.Replace(valid, next, "", 1), "null", "[]", "{}", "not json"} {
		data := []byte(raw)
		signature := ed25519.Sign(key, data)
		if cfg.acceptsTransition(data, signature, now) != (i == 0) || cfg.acceptsTransition(data, signature, now.Add(time.Hour)) {
			t.Fatalf("invalid transition decision at %d", i)
		}
		signature[0] ^= 1
		if cfg.acceptsTransition(data, signature, now) {
			t.Fatal("changed signature accepted")
		}
	}
}

// Use the same signed bytes as the endpoint to check the entire transition.
// Generate the public vectors with scripts/publisher-rotation-fixture.mjs.
type publisherMatrix struct {
	Runtime                                                                               signedEnvelope
	RuntimeProof                                                                          []byte
	Edition, Active, Previous, Pin, OldPin                                                string
	Anchor, Release, Retired                                                              signedEnvelope
	AnchorProof, ReleaseProof, RetiredProof, OldPublisherProof, Installer, InstallerProof []byte
}

func loadPublisherMatrix(t *testing.T) publisherMatrix {
	path := os.Getenv("MILVAGO_TEST_PUBLISHER_MATRIX")
	if path == "" {
		t.Skip("requires temporary publisher rotation fixtures")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var data publisherMatrix
	if err := json.Unmarshal(raw, &data); err != nil || data.Edition != Edition {
		t.Fatal("invalid rotation fixture", err)
	}
	return data
}

func TestPublisherRotationInterop(t *testing.T) {
	data := loadPublisherMatrix(t)
	clearRuntimeConfig(t)
	dir := t.TempDir()
	t.Setenv("MILVAGO_INSTALLER_DIRECTORY", dir)
	t.Setenv("MILVAGO_UPDATE_PUBLIC_KEY", data.Active)
	t.Setenv("MILVAGO_PUBLISHER_V2", data.Pin)
	for _, key := range []string{data.Active, strings.Split(data.Pin, ":")[2], data.Previous + "\n", "invalid"} {
		t.Setenv("MILVAGO_PREVIOUS_UPDATE_PUBLIC_KEY", key)
		if loadTrustConfig(&Config{}) == nil {
			t.Fatal("invalid predecessor configuration accepted")
		}
	}
	t.Setenv("MILVAGO_PREVIOUS_UPDATE_PUBLIC_KEY", data.Previous)
	a := &App{config: Config{channel: &hybridRuntime{}}}
	if err := loadTrustConfig(&a.config); err != nil {
		t.Fatal(err)
	}
	put := func(name string, v any) {
		t.Helper()
		contents, ok := v.([]byte)
		if !ok {
			var err error
			contents, err = json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, name), contents, 0600); err != nil {
			t.Fatal(err)
		}
	}
	target := "aarch64-apple-darwin"
	runtimeName := Edition + "-macos-1.2.3-runtime-" + target + ".v2.json"
	runtimeManifest := UpdateManifest{Edition: Edition, Platform: "macos", Format: "pkg", Version: "1.2.3", ExpiresAt: time.Now().Add(time.Hour)}
	runtimeRaw, err := json.Marshal(data.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.runtimeDelivery(runtimeRaw, runtimeManifest, target, true); err == nil {
		t.Fatal("missing runtime proof accepted")
	}
	put(runtimeName, data.ReleaseProof)
	if _, err = a.runtimeDelivery(runtimeRaw, runtimeManifest, target, true); err == nil {
		t.Fatal("release proof reused for runtime")
	}
	put(runtimeName, data.RuntimeProof)
	for _, hybrid := range []bool{false, true} {
		expected := runtimeRaw
		if hybrid {
			expected = data.RuntimeProof
		}
		got, err := a.runtimeDelivery(runtimeRaw, runtimeManifest, target, hybrid)
		if err != nil || !bytes.Equal(got, expected) {
			t.Fatal("wrong runtime delivery", err)
		}
		if _, err := a.runtimeDelivery(runtimeRaw, runtimeManifest, "x86_64-apple-darwin", hybrid); err == nil {
			t.Fatal("runtime target substitution")
		}
	}
	put("anchor.json", data.Anchor)
	if _, offered := a.readUpdateAnchor(); offered {
		t.Fatal("missing second signature accepted")
	}
	put(Edition+"-anchor.v2.json", data.AnchorProof)
	if env, offered := a.readUpdateAnchor(); !offered || env != data.Anchor {
		t.Fatal("handover unavailable")
	}
	release := Edition + "-linux-update"
	check := func(env signedEnvelope, proof []byte, want bool) {
		t.Helper()
		put(release+".json", env)
		put(release+".v2.json", proof)
		got, manifest, err := a.readUpdateManifest(Edition, "linux")
		if (err == nil) != want || (want && (got != env || manifest.Version != "1.2.3")) {
			t.Fatalf("release acceptance mismatch, wanted %v, error %v", want, err)
		}
	}
	check(data.Release, data.ReleaseProof, true)
	check(data.Release, data.OldPublisherProof, false)
	check(data.Retired, data.RetiredProof, false)
	put(Edition+"-linux.json", data.Installer)
	put("test.tar.gz", []byte("synthetic-archive"))
	if _, _, err := a.releaseBundle("linux"); err == nil {
		t.Fatal("unsigned installer accepted")
	}
	put(Edition+"-linux.v2.json", data.InstallerProof)
	if _, _, err := a.releaseBundle("linux"); err != nil {
		t.Fatal(err)
	}
	put("test.tar.gz", []byte("synthetic-archivX"))
	if _, _, err := a.releaseBundle("linux"); err == nil {
		t.Fatal("different artifact accepted")
	}
	put("test.tar.gz", []byte("synthetic-archive"))
	a.config.previousUpdateKey = nil
	if _, offered := a.readUpdateAnchor(); offered {
		t.Fatal("retired predecessor accepted")
	}
	check(data.Release, data.ReleaseProof, true)
	a.config.publisherV2 = nil
	check(data.Release, data.ReleaseProof, false)
	if _, _, err := a.releaseBundle("linux"); err == nil {
		t.Fatal("lost hybrid trust silently enabled legacy delivery")
	}
}

// Configure the in-process server with public test vectors only. Keep the
// update binary distinct from the first-install archive.
func stagePublisherMatrix(t *testing.T, a *App) publisherMatrix {
	t.Helper()
	data := loadPublisherMatrix(t)
	dir := t.TempDir()
	t.Setenv("MILVAGO_INSTALLER_DIRECTORY", dir)
	t.Setenv("MILVAGO_PREVIOUS_UPDATE_PUBLIC_KEY", data.Previous)
	t.Setenv("MILVAGO_UPDATE_PUBLIC_KEY", data.Active)
	t.Setenv("MILVAGO_PUBLISHER_V2", data.Pin)
	t.Setenv("MILVAGO_EXPORT_CA_FILE", "")
	if err := loadTrustConfig(&a.config); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]any{
		"anchor.json": data.Anchor, Edition + "-anchor.v2.json": data.AnchorProof,
		Edition + "-linux-update.json": data.Release, Edition + "-linux-update.v2.json": data.ReleaseProof,
		Edition + "-linux.json": data.Installer, Edition + "-linux.v2.json": data.InstallerProof,
		"test.tar.gz":                         []byte("synthetic-archive"),
		"milvago-" + Edition + "-1.2.3-linux": []byte("synthetic-release"),
	} {
		raw, ok := contents.([]byte)
		if !ok {
			var err error
			raw, err = json.Marshal(contents)
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return data
}
