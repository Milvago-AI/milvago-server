package app

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"milvago/server/internal/agentchannel"
)

// Each worker owns its TLS listeners, policy caches and runtime pool. Only
// the parent has migration credentials. No key material in argv or logs.
type replicaInput struct {
	Database, Issuer string
	Channel          channelSettings
}
type replicaStats struct {
	Addresses                                                    [2]string
	Requests, Policies, Staged, Activated                        int
	DeniedProfile, DeniedActivation, DeniedRenewal, DeniedPolicy int
	Last                                                         agentchannel.Pin
}

type replicaResponse struct {
	http.ResponseWriter
	record func(int)
}

func (w replicaResponse) WriteHeader(status int) {
	w.record(status)
	w.ResponseWriter.WriteHeader(status)
}

func (w replicaResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func replicaDatabase(dsn, role string) bool {
	u, err := url.Parse(dsn)
	return err == nil && u.Scheme == "postgres" && u.Hostname() == "127.0.0.1" && u.Path == "/milvago_test" && u.User != nil && u.User.Username() == role && u.RawQuery == "sslmode=disable" && u.Fragment == ""
}

func TestHybridReplicaWorker(t *testing.T) {
	if os.Getenv("MILVAGO_TEST_REPLICA") != "1" {
		t.Skip("child process only")
	}
	var length uint32
	if binary.Read(os.Stdin, binary.BigEndian, &length) != nil || length == 0 || length > 1<<20 {
		t.Fatal("invalid fixture length")
	}
	raw := make([]byte, length)
	defer clear(raw)
	var input replicaInput
	if _, err := io.ReadFull(os.Stdin, raw); err != nil || json.Unmarshal(raw, &input) != nil {
		t.Fatal("invalid fixture")
	}
	clear(raw)
	if !replicaDatabase(input.Database, "milvago_runtime") {
		t.Fatal("expected disposable runtime database")
	}
	provider, err := url.Parse(input.Issuer)
	if err != nil || provider.Scheme != "http" || provider.Hostname() != "127.0.0.1" {
		t.Fatal("expected test provider")
	}
	ctx := t.Context()
	block, _ := aes.NewCipher(make([]byte, 32))
	gcm, _ := cipher.NewGCM(block)
	cfg := Config{
		Role: RoleAPI, DatabaseURL: input.Database, RuntimeRole: "milvago_runtime",
		AppURL: "http://localhost:4020", Issuer: input.Issuer,
		ClientID: "test-console", ClientSecret: "test-client-secret",
		SessionCipher: gcm, ContentKeys: testContentKeys(), ContentVersion: 1,
		SigningKey: rotationSigningKey(),
	}
	if err := configureChannel(&cfg, input.Channel, bytes.Repeat([]byte{92}, 32)); err != nil {
		t.Fatal("channel configuration")
	}
	cfg.channel.enrollment, cfg.channel.operational = "127.0.0.1:0", "127.0.0.1:0"
	db, err := OpenRuntimeDatabase(ctx, cfg)
	if err != nil {
		t.Fatal("runtime pool")
	}
	defer db.Close()
	a, err := New(ctx, cfg, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal("API startup")
	}
	var stats replicaStats
	var mu sync.Mutex
	handler := a.Handler()
	servers, listeners, err := a.AgentListeners(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v5/policy" {
			mu.Lock()
			stats.Policies++
			stats.Last, _ = r.Context().Value(verifiedDevicePin{}).(agentchannel.Pin)
			mu.Unlock()
		}
		handler.ServeHTTP(w, r)
	}))
	if err != nil || len(listeners) != 2 {
		t.Fatal("agent listeners")
	}
	done := make(chan error, len(servers))
	for i, ln := range listeners {
		stats.Addresses[i] = ln.Addr().String()
	}
	for i, srv := range servers {
		// Count every HTTP request before transport authorization. Record the
		// exact route and status before the response reaches the client.
		inner := srv.Handler
		srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			stats.Requests++
			mu.Unlock()
			inner.ServeHTTP(replicaResponse{w, func(status int) {
				mu.Lock()
				defer mu.Unlock()
				switch r.URL.Path {
				case "/v5/certificates":
					if status == http.StatusCreated {
						stats.Staged++
					}
					if status == http.StatusUnauthorized {
						stats.DeniedRenewal++
					}
				case "/v5/certificates/activate":
					if status == http.StatusNoContent {
						stats.Activated++
					}
					if status == http.StatusUnauthorized {
						stats.DeniedActivation++
					}
				case "/v5/profile":
					if status == http.StatusUnauthorized {
						stats.DeniedProfile++
					}
				case "/v5/policy":
					if status == http.StatusUnauthorized {
						stats.DeniedPolicy++
					}
				}
			}}, r)
		})
		srv.ErrorLog = slog.NewLogLogger(slog.NewTextHandler(io.Discard, nil), slog.LevelError)
		defer srv.Close()
		go func() { done <- srv.Serve(listeners[i]) }()
	}
	enc := json.NewEncoder(os.Stdout)
	for {
		mu.Lock()
		snapshot := stats
		mu.Unlock()
		if enc.Encode(snapshot) != nil {
			t.Fatal("report failed")
		}
		var cmd [1]byte
		if _, err := io.ReadFull(os.Stdin, cmd[:]); err != nil {
			t.Fatal("control pipe")
		}
		if cmd[0] == 'Q' {
			break
		}
		if cmd[0] != 'S' {
			t.Fatal("unknown control command")
		}
	}
	stop, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		if srv.Shutdown(stop) != nil || <-done != http.ErrServerClosed {
			t.Fatal("listener shutdown")
		}
	}
}

func rotationSigningKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{25}, 32))
}

type testReplica struct {
	cmd       *exec.Cmd
	input     io.WriteCloser
	output    *json.Decoder
	addresses [2]string
}

func startTestReplica(t *testing.T, ctx context.Context, f *securityFixture, spec channelSettings) *testReplica {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestHybridReplicaWorker$", "-test.timeout=110s")
	cmd.Env = []string{"MILVAGO_TEST_REPLICA=1", "GOMAXPROCS=2"}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		in.Close()
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
	raw, err := json.Marshal(replicaInput{f.config.DatabaseURL, f.config.Issuer, spec})
	defer clear(raw)
	if err != nil || len(raw) > 1<<20 || binary.Write(in, binary.BigEndian, uint32(len(raw))) != nil {
		t.Fatal("worker setup")
	}
	if _, err = in.Write(raw); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(out)
	var ready replicaStats
	if err = dec.Decode(&ready); err != nil {
		t.Fatal("worker startup failed", err)
	}
	for _, addr := range ready.Addresses {
		host, _, err := net.SplitHostPort(addr)
		if err != nil || host != "127.0.0.1" {
			t.Fatal("unexpected listener")
		}
	}
	return &testReplica{cmd, in, dec, ready.Addresses}
}

func (p *testReplica) stats(t *testing.T) replicaStats {
	t.Helper()
	var status replicaStats
	if _, err := p.input.Write([]byte{'S'}); err != nil || p.output.Decode(&status) != nil || status.Addresses != p.addresses {
		t.Fatal("worker unavailable")
	}
	return status
}

func (p *testReplica) stop(t *testing.T) {
	t.Helper()
	if _, err := p.input.Write([]byte{'Q'}); err != nil {
		t.Fatal(err)
	}
	p.input.Close()
	if err := p.cmd.Wait(); err != nil {
		t.Fatal("worker shutdown", err)
	}
}

// Switch only the TCP destination. TLS stays end to end on both routes.
type replicaFront struct {
	listeners []net.Listener
	target    atomic.Pointer[testReplica]
	forwarded atomic.Int32
}

func newReplicaFront(t *testing.T) *replicaFront {
	front := &replicaFront{}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		for _, ln := range front.listeners {
			ln.Close()
		}
		wg.Wait()
	})
	for i := range 2 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		front.listeners = append(front.listeners, ln)
		wg.Go(func() {
			for {
				client, err := ln.Accept()
				if err != nil {
					return
				}
				node := front.target.Load()
				if node == nil {
					client.Close()
					continue
				}
				wg.Go(func() {
					defer client.Close()
					upstream, err := net.DialTimeout("tcp", node.addresses[i], time.Second)
					if err != nil {
						return
					}
					defer upstream.Close()
					front.forwarded.Add(1)
					deadline := time.Now().Add(20 * time.Second)
					client.SetDeadline(deadline)
					upstream.SetDeadline(deadline)
					wg.Go(func() { io.Copy(upstream, client); upstream.Close() })
					io.Copy(client, upstream)
				})
			}
		})
	}
	return front
}
