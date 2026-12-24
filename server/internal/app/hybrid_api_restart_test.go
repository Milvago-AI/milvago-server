package app

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"testing"
	"time"
)

// Run the actual runtime DB checks and HTTP stack in a clean process with
// no migration credentials or inherited caches. Provision only generated
// material over an anonymous pipe. Only the lab's loopback DB is eligible.
type fleetRuntimeInput struct {
	Settings channelSettings
	Database string
}

func TestFleetRuntimeChild(t *testing.T) {
	if os.Getenv("MILVAGO_TEST_API_CHILD") != "1" {
		t.Skip("requires fleet controller")
	}
	input := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20))
	var fixture fleetRuntimeInput
	if input.Decode(&fixture) != nil || !regexp.MustCompile(`^postgres://milvago_runtime:[0-9a-f]{64}@127\.0\.0\.1:5432/milvago_test\?sslmode=disable$`).MatchString(fixture.Database) {
		t.Fatal("invalid runtime fixture")
	}
	for _, addr := range []string{fixture.Settings.Enrollment, fixture.Settings.Operational} {
		host, _, err := net.SplitHostPort(addr)
		if err != nil || host != "127.0.0.1" {
			t.Fatal("non-local fleet address")
		}
	}
	issuer := identityProvider(t)
	session := bytes.Repeat([]byte{92}, 32)
	block, err := aes.NewCipher(session)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	c := Config{Role: RoleAPI, DatabaseURL: fixture.Database, RuntimeRole: "milvago_runtime", AppURL: "http://localhost:4020", Issuer: issuer.server.URL, ClientID: "test-console", ClientSecret: "test-client-secret", SessionCipher: gcm, ContentKeys: testContentKeys(), ContentVersion: 1, SigningKey: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{25}, 32))}
	if err := configureChannel(&c, fixture.Settings, session); err != nil {
		t.Fatal("invalid restart profile")
	}
	pool, err := OpenRuntimeDatabase(t.Context(), c)
	if err != nil {
		t.Fatal("runtime database not ready")
	}
	defer pool.Close()
	api, err := New(t.Context(), c, pool, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal("API startup failed")
	}
	servers, listeners, err := api.AgentListeners(api.Handler())
	if err != nil || len(servers) != 2 {
		t.Fatal("listeners not reopened")
	}
	for i, srv := range servers {
		go srv.Serve(listeners[i])
		defer srv.Close()
	}
	fmt.Print("A")
	var expected uint64
	if input.Decode(&expected) != nil || expected < 1 || expected > 48 || api.crypto.proofOnly.Load() != expected || api.crypto.configSent.Load() != 0 || api.crypto.certActivated.Load() != 0 {
		t.Fatal("unexpected proof or activation count")
	}
	fmt.Print("P")
	var stop bool
	if input.Decode(&stop) != nil || !stop {
		t.Fatal("missing shutdown request")
	}
}

func checkAPIProcessRestart(t *testing.T, f *securityFixture, settings channelSettings, servers []*http.Server, listeners []net.Listener, clients []*fleetProbe) {
	t.Helper()
	settings.Enrollment, settings.Operational = listeners[0].Addr().String(), listeners[1].Addr().String()
	settings.EnrollmentURL, settings.OperationalURL = "https://"+settings.Enrollment, "https://"+settings.Operational
	for _, srv := range servers {
		if err := srv.Close(); err != nil {
			t.Fatal(err)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	wave := func(cmd byte, peers []*fleetProbe) {
		for _, p := range peers {
			p.send(t, cmd)
		}
		for _, p := range peers {
			var result [2]uint64
			p.receive(t, &result)
			if result[0] != p.revision || result[1] > 9000000 {
				t.Fatal("policy changed or unavailable across API restart")
			}
		}
	}
	for _, crash := range []bool{true, false} {
		func() {
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, exe, "-test.run=^TestFleetRuntimeChild$", "-test.timeout=40s")
			child.Env = []string{"MILVAGO_TEST_API_CHILD=1"}
			in, err := child.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			out, err := child.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer out.Close()
			if err = child.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if child.ProcessState == nil {
					child.Process.Kill()
					child.Wait()
				}
			}()
			send := func(value any) {
				if err := json.NewEncoder(in).Encode(value); err != nil {
					t.Fatal("runtime pipe closed")
				}
			}
			expect := func(want byte) {
				var b [1]byte
				if _, err := io.ReadFull(out, b[:]); err != nil || b[0] != want {
					t.Fatalf("missing runtime confirmation %c", want)
				}
			}
			send(fleetRuntimeInput{settings, f.config.DatabaseURL})
			expect('A')
			current := clients
			if !crash {
				clients[0].send(t, 'R')
				var result byte
				clients[0].receive(t, &result)
				if result != 'D' {
					t.Fatal("revocation not enforced after restart")
				}
				current = clients[1:]
			}
			wave('F', current)
			send(len(current))
			expect('P')
			if crash {
				if err := child.Process.Kill(); err != nil {
					t.Fatal(err)
				}
				if err := child.Wait(); err == nil || ctx.Err() != nil {
					t.Fatal("unexpected API exit")
				}
				return
			}
			send(true)
			if err := child.Wait(); err != nil {
				t.Fatal("replacement API failed")
			}
		}()
		if crash {
			wave('X', clients)
			// An independent console instance can revoke a device while the
			// endpoint listeners are down. Cold start must read that decision.
			requireHTTP(t, f.call("POST", "/api/devices/"+clients[0].id+"/revoke", nil, f.sessionCookie, f.session.CSRF, f.config.AppURL, ""), 200)
		}
	}
	t.Logf("API process restarted: %d offline caches preserved, one revocation enforced, %d proof-only renewals", len(clients), len(clients)-1)
}
