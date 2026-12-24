package app

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Go through the strict file decoder so an ignored field cannot simulate
// a working rotation. No previous private key is ever provisioned.
func TestIssuerOverlap(t *testing.T) {
	const org = "2c85846e-eda3-4380-952d-949907db0862"
	raw, err := os.ReadFile(testChannelFile(t, org))
	if err != nil {
		t.Fatal(err)
	}
	var spec channelSettings
	if err = json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	old, oldKey, _ := testHybridCert(t, nil, nil, "retiring")
	active := spec.Tenants[0]
	now := time.Now().UTC().Truncate(time.Second)
	until := now.Add(24 * time.Hour)
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	const device = "9f78fd77-b190-4f90-b2d0-faf8a754f507"
	der, oldPin, err := (deviceAuthority{old, oldKey}).issue(device, csr, now)
	if err != nil {
		t.Fatal(err)
	}
	client, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	state := tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, CipherSuite: tls.TLS_AES_256_GCM_SHA384, PeerCertificates: []*x509.Certificate{client}}
	file := filepath.Join(t.TempDir(), "rotation.json")
	t.Setenv("MILVAGO_AGENT_CHANNEL_MODE", "strict")
	load := func(previous any, valid bool) *hybridRuntime {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		if previous != nil {
			doc["organizations"].([]any)[0].(map[string]any)["previous_issuer"] = previous
		}
		data, err := json.Marshal(doc)
		if err != nil || os.WriteFile(file, data, 0600) != nil {
			t.Fatal("write test channel")
		}
		c := Config{Role: RoleAPI}
		err = loadChannel(&c, file, bytes.Repeat([]byte{92}, 32))
		if (err == nil) != valid || (c.channel != nil) != valid || (c.signedPolicies != nil) != valid {
			t.Fatalf("expected valid=%t, channel load: %v", valid, err)
		}
		return c.channel
	}
	for _, previous := range []any{
		map[string]any{}, map[string]any{"issuer_der": old.Raw}, map[string]any{"retire_at": until},
		map[string]any{"issuer_der": old.Raw, "retire_at": until, "issuer_pkcs8": "private"},
		map[string]any{"issuer_der": old.Raw, "retire_at": now.Add(31 * 24 * time.Hour)},
		map[string]any{"issuer_der": old.Raw, "retire_at": "no-date"},
		map[string]any{"issuer_der": []byte("image"), "retire_at": until},
		map[string]any{"issuer_der": active.Certificate, "retire_at": until},
		map[string]any{"issuer_der": spec.Root, "retire_at": until},
		map[string]any{"issuer_der": spec.Certificate, "retire_at": until},
	} {
		load(previous, false)
	}
	if _, err := load(nil, true).verifier.Verify(state, now); err == nil {
		t.Fatal("trusted unconfigured issuer")
	}
	ch := load(map[string]any{"issuer_der": old.Raw, "retire_at": until}, true)
	if ch.live.VerifyConnection(state) != nil {
		t.Fatal("old certificate rejected during overlap")
	}
	for _, tc := range []struct {
		when  time.Time
		valid bool
	}{{until.Add(-time.Nanosecond), true}, {until, false}, {until.Add(time.Second), false}} {
		pin, err := ch.verifier.Verify(state, tc.when)
		if (err == nil) != tc.valid || (tc.valid && pin != oldPin) {
			t.Fatal("wrong issuer retirement boundary")
		}
	}
	// A fresh configuration models a process still inside the overlap.
	ch = load(map[string]any{"issuer_der": old.Raw, "retire_at": until}, true)
	// Credentials on the routing cache must still belong to this issuer's tenant.
	a := &App{config: Config{channel: ch}}
	a.deviceRouting.put(devicePinDigest(oldPin), "7c750368-3483-4495-84ec-1a92f5ca869c", device, time.Now())
	var denied bool
	handler := AgentHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := a.identifyDevice(r)
		denial, ok := err.(apiError)
		denied = ok && denial.status == 401 && denial.code == "device_unauthorized"
	}), ch.verifier)
	req := httptest.NewRequest("GET", "https://127.0.0.1/v5/profile", nil)
	req.TLS = &state
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if !denied {
		t.Fatal("wrong tenant accepted from routing cache")
	}
	_, pin, err := ch.authorities[org].issue(device, csr, now)
	if err != nil || pin.Issuer == oldPin.Issuer {
		t.Fatal("renewal issued by old key")
	}
	retired := load(map[string]any{"issuer_der": old.Raw, "retire_at": now.Add(-time.Second)}, true)
	if _, err := retired.verifier.Verify(state, now.Add(-10*time.Second)); err == nil {
		t.Error("a clock rollback revived an issuer already retired at startup")
	}
	// The existing alert must cover the overlap cutoff without exposing the tenant.
	token := randomToken()
	metrics := &App{config: Config{Role: RoleAPI, MetricsToken: token, channel: ch}}
	metrics.registerMetrics()
	body := scrape(metrics.Handler(), token).Body.String()
	_, part, _ := strings.Cut(body, "\nmilvago_channel_renew_before_seconds ")
	value, _, _ := strings.Cut(part, "\n")
	seconds, err := strconv.ParseFloat(value, 64)
	if err != nil || seconds != float64(until.Unix()) || strings.Contains(body, org) {
		t.Error("missing unlabelled retirement deadline")
	}
	if retired.live.VerifyConnection(state) == nil {
		t.Fatal("restart revived retired authority")
	}
}
