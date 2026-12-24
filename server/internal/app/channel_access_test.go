package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testChannelFile(t *testing.T, org string) string {
	t.Helper()
	root, key, _ := testHybridCert(t, nil, nil, "test-root")
	server, _, priv := testHybridCert(t, root, key, "test-server")
	authority, _, caKey := testHybridCert(t, nil, nil, "test-authority")
	tenant := tenantMaterial{ID: org, Keyset: "test1", Seed: bytes.Repeat([]byte{44}, 32), Certificate: authority.Raw, Key: caKey}
	raw, err := json.Marshal(channelSettings{root.Raw, "https://127.0.0.1:1", "https://127.0.0.1:2", "127.0.0.1:1", "127.0.0.1:2", server.Raw, priv, []tenantMaterial{tenant}})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "channel.json")
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestHybridAccessMode(t *testing.T) {
	session := bytes.Repeat([]byte{92}, 32)
	file := testChannelFile(t, "2c85846e-eda3-4380-952d-949907db0862")
	for _, tc := range []struct {
		mode, path    string
		valid, legacy bool
	}{
		{"", "", true, false}, {"", file, true, false}, {"strict", file, true, false}, {"migration", file, true, true},
		{"strict", "", false, false}, {"migration", "", false, false}, {"strict", file + ".missing", false, false},
		{"migration ", file, false, false}, {"MIGRATION", file, false, false}, {"classic", file, false, false}, {"off", "", false, false},
	} {
		t.Setenv("MILVAGO_AGENT_CHANNEL_MODE", tc.mode)
		c := Config{Role: RoleAPI}
		err := loadChannel(&c, tc.path, session)
		if (err == nil) != tc.valid || (c.channel != nil) != (tc.valid && tc.path != "") || (c.channel != nil && c.channel.allowLegacy) != tc.legacy {
			t.Fatalf("unexpected channel for mode %q with file=%t: %v", tc.mode, tc.path != "", err)
		}
	}
}

func TestHybridPublicChannel(t *testing.T) {
	f := newSecurityFixture(t)
	f.p.email = "admin@example.test"
	f.p.subject = "test-owner"
	f.loginOwner(t)
	device := f.testEnrollAndPolicy(t)
	f.a.config.SigningKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{25}, 32))
	file := testChannelFile(t, f.session.Organization.ID)
	session := bytes.Repeat([]byte{92}, 32)
	t.Setenv("MILVAGO_AGENT_CHANNEL_MODE", "")
	if err := loadChannel(&f.a.config, file, session); err != nil {
		t.Fatal(err)
	}
	f.a.registerChannelRoutes()
	// The old credential is still valid. Reject it before authentication,
	// including on escaped aliases, while the console remains available.
	handler := f.a.Handler()
	paths := []string{
		"POST /v1/events", "GET /v1/discovery/policy", "POST /v1/discovery/reports",
		"GET /v2/policy", "POST /v2/events", "POST /v2/events/complete", "POST /v2/identity/start",
		"GET /v2/update", "GET /v2/update/anchor", "POST /v2/update/status",
		"GET /v3/detection-catalog", "POST /v3/enforcement", "POST /v4/dlp/enforcement", "POST /v5/install/reinstallation",
		"POST /v1/enroll", "GET /v1/policy", "HEAD /%761/policy", "POST /v2/install",
		"POST /v2/install/reinstallation", "POST /v2/enroll", "GET /v2/update/artifact/abc",
		"DELETE /v2/identity", "POST /v2/heartbeat", "GET /v3/policy", "GET /v4/policy",
		"GET /v5/profile", "POST /v5/certificates", "GET /v5/policy", "POST /v5/certificates/activate",
	}

	for _, p := range paths {
		method, path, _ := strings.Cut(p, " ")
		r := httptest.NewRequest(method, "https://example.test"+path, nil)
		r.Header.Set("Authorization", "Bearer "+device.Credential)
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-Client-Cert", "test")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), "hybrid_channel_required") {
			t.Fatalf("%s did not refuse public access: %d", p, w.Code)
		}
	}
	if f.a.crypto.publicRejected.Load() != uint64(len(paths)) {
		t.Fatal("missing public refusal metric")
	}
	requireHTTP(t, f.call("GET", "/health/live", nil, nil, "", "", ""), 200)
	requireHTTP(t, f.call("GET", "/api/session", nil, f.sessionCookie, "", "", ""), 200)
	t.Setenv("MILVAGO_AGENT_CHANNEL_MODE", "migration")
	if err := loadChannel(&f.a.config, file, session); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, f.call("GET", "/v1/policy", nil, nil, "", "", device.Credential), 200)
}

func TestHybridEnrollmentBoundary(t *testing.T) {
	handler := enrollmentHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if trusted, _ := r.Context().Value(enrollmentTransport{}).(bool); !trusted {
			t.Fatal("missing enrollment marker")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
		want   int
	}{
		{"hybrid", func(r *http.Request) {}, 204},
		{"plain", func(r *http.Request) { r.TLS = nil }, 401},
		{"classic", func(r *http.Request) { r.TLS.CurveID = tls.X25519 }, 401},
		{"old", func(r *http.Request) { r.TLS.Version = tls.VersionTLS12 }, 401},
		{"resumed", func(r *http.Request) { r.TLS.DidResume = true }, 401},
		{"incomplete", func(r *http.Request) { r.TLS.HandshakeComplete = false }, 401},
		{"other suite", func(r *http.Request) { r.TLS.CipherSuite = tls.TLS_AES_128_GCM_SHA256 }, 401},
		{"cookie", func(r *http.Request) { r.Header.Set("Cookie", "test=1") }, 401},
		{"ambiguous", func(r *http.Request) { r.Header["Authorization"] = []string{"first", "second"} }, 401},
		{"operational", func(r *http.Request) { r.URL.Path = "/v2/heartbeat" }, 404},
		{"console", func(r *http.Request) { r.URL.Path = "/api/setup" }, 404},
	} {
		r := httptest.NewRequest("POST", "/v2/install", nil)
		r.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, CipherSuite: tls.TLS_AES_256_GCM_SHA384}
		tc.change(r)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, w.Code, tc.want)
		}
	}
}
