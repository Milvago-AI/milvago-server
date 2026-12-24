package app

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// Change only the listener clock. Both certificates are valid at the time
// the independent Rust client opens the channel, including on reconnection.
func expiryFixture(t *testing.T, rootFirst bool) (*App, *tls.ConnectionState, []byte, time.Time) {
	t.Helper()
	root, signer, _ := testHybridCert(t, nil, nil, "test-root")
	leaf, leafKey, secret := testHybridCert(t, root, signer, "test-server")
	target := *leaf
	subject := leafKey
	if rootFirst {
		target = *root
		subject = signer
	}
	target.NotAfter = time.Now().UTC().Truncate(time.Second).Add(24 * time.Hour)
	raw, err := x509.CreateCertificate(rand.Reader, &target, root, subject.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	anchor, cert := root.Raw, leaf.Raw
	if rootFirst {
		anchor = raw
	} else {
		cert = raw
	}
	issuer, _, issuerKey := testHybridCert(t, nil, nil, "device-ca")
	const org = "2c85846e-eda3-4380-952d-949907db0862"
	tenant := tenantMaterial{ID: org, Keyset: "test1", Seed: bytes.Repeat([]byte{44}, 32), Certificate: issuer.Raw, Key: issuerKey}
	settings := channelSettings{anchor, "https://127.0.0.1:1", "https://127.0.0.1:2", "127.0.0.1:1", "127.0.0.1:2", cert, secret, []tenantMaterial{tenant}}
	a := &App{}
	if err := configureChannel(&a.config, settings, bytes.Repeat([]byte{92}, 32)); err != nil {
		t.Fatal(err)
	}
	ch := a.config.channel
	ch.enrollment, ch.operational = "127.0.0.1:0", "127.0.0.1:0"
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	der, _, err := ch.authorities[org].issue("9f78fd77-b190-4f90-b2d0-faf8a754f507", csr, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	client, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(pkcs8) })
	state := &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, CipherSuite: tls.TLS_AES_256_GCM_SHA384, PeerCertificates: []*x509.Certificate{client}}
	return a, state, pkcs8, target.NotAfter
}

func TestAgentListenerValidity(t *testing.T) {
	for _, name := range []string{"leaf", "root"} {
		t.Run(name, func(t *testing.T) {
			a, live, _, deadline := expiryFixture(t, name == "root")
			ch := a.config.channel
			var now time.Time
			ch.setup.Time = func() time.Time { return now }
			ch.live.Time = ch.setup.Time
			calls := 0
			servers, listeners, err := a.AgentListeners(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls++; w.WriteHeader(204) }))
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range listeners {
				defer l.Close()
			}
			setup := *live
			setup.PeerCertificates = nil
			root, err := x509.ParseCertificate(ch.anchor)
			if err != nil {
				t.Fatal(err)
			}
			start := root.NotBefore
			if leafStart := ch.setup.Certificates[0].Leaf.NotBefore; leafStart.After(start) {
				start = leafStart
			}
			for i, cs := range []*tls.ConnectionState{&setup, live} {
				for _, tc := range []struct {
					when  time.Time
					valid bool
				}{
					{deadline.Add(-time.Nanosecond), true}, {deadline, false}, {deadline.Add(time.Second), false}, {start.Add(-time.Nanosecond), false},
				} {
					now = tc.when
					r := httptest.NewRequest("GET", "https://127.0.0.1/v5/profile", nil)
					r.TLS = cs
					w := httptest.NewRecorder()
					before := calls
					servers[i].Handler.ServeHTTP(w, r)
					if tc.valid {
						if w.Code != 204 || calls != before+1 {
							t.Errorf("valid listener %d rejected: %d", i, w.Code)
						}
					} else if calls != before || w.Code != 503 || w.Header().Get("Connection") != "close" || w.Header().Get("Cache-Control") != "no-store" || w.Body.Len() != 0 {
						t.Errorf("listener %d admitted outside validity: status %d, dispatches %d", i, w.Code, calls-before)
					}
				}
			}
		})
	}
}

func TestAgentKeepAliveExpiry(t *testing.T) {
	path := os.Getenv("MILVAGO_TLS_PROBE")
	if path == "" {
		t.Skip("requires Rust probe")
	}
	for _, role := range []string{"leaf", "root"} {
		for i, name := range []string{"enroll", "live"} {
			t.Run(role+"-"+name, func(t *testing.T) {
				a, state, key, deadline := expiryFixture(t, role == "root")
				ch := a.config.channel
				var calls, connections atomic.Int32
				ch.setup.Time = func() time.Time {
					if calls.Load() > 0 {
						return deadline
					}
					return deadline.Add(-time.Nanosecond)
				}
				ch.live.Time = ch.setup.Time
				servers, listeners, err := a.AgentListeners(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method != "GET" || r.URL.Path != "/v5/profile" {
						t.Error("wrong route")
					}
					calls.Add(1)
					w.WriteHeader(http.StatusNoContent)
				}))
				if err != nil {
					t.Fatal(err)
				}
				defer listeners[1-i].Close()
				srv := servers[i]
				srv.ErrorLog = log.New(io.Discard, "", 0)
				srv.ConnState = func(_ net.Conn, st http.ConnState) {
					if st == http.StateNew {
						connections.Add(1)
					}
				}
				done := make(chan error, 1)
				go func() { done <- srv.Serve(listeners[i]) }()
				defer func() {
					srv.Close()
					if err := <-done; err != http.ErrServerClosed {
						t.Error(err)
					}
				}()
				var in, out bytes.Buffer
				inputs := [][]byte{ch.anchor}
				if i == 1 {
					inputs = append(inputs, state.PeerCertificates[0].Raw, key)
				}
				for _, v := range inputs {
					if err := binary.Write(&in, binary.BigEndian, uint32(len(v))); err != nil {
						t.Fatal(err)
					}
					in.Write(v)
				}
				defer clear(in.Bytes())
				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				defer cancel()
				port := listeners[i].Addr().(*net.TCPAddr).Port
				cmd := exec.CommandContext(ctx, path, "keepalive", strconv.Itoa(port), name)
				cmd.Env = []string{}
				cmd.Stdin = bytes.NewReader(in.Bytes())
				cmd.Stdout = &out
				cmd.Stderr = os.Stderr
				err = cmd.Run()
				// Code 25 requires rustls to receive BadCertificate on the new
				// connection. An EOF, timeout or unrelated failure cannot satisfy it.
				if ctx.Err() != nil || err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 25 ||
					out.String() != "204 false false\n503 true true\n" || calls.Load() != 1 || connections.Load() != 2 {
					t.Fatalf("unexpected expiry sequence %q, dispatches %d, connections %d, exit %v", out.String(), calls.Load(), connections.Load(), err)
				}
			})
		}
	}
}
