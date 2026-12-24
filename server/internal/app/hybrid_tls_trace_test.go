package app

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"
)

// This trace belongs only to the isolated systemd test. Keep it separate
// from the strict server log so a failed handshake always fails that check.
// No payloads, URLs, credentials, addresses, certificates or raw errors.
type systemdTLSRecord struct {
	ID        uint64 `json:"id"`
	Port      int    `json:"source_port"`
	Channel   string `json:"channel"`
	Event     string `json:"event"`
	Elapsed   int64  `json:"elapsed_us"`
	Timestamp int64  `json:"unix_us"`
}

type systemdTLSSession struct {
	id     uint64
	start  time.Time
	hello  bool
	active bool
}

type systemdTLSTrace struct {
	mu       sync.Mutex
	out      io.Writer
	seq      uint64
	sessions map[net.Conn]*systemdTLSSession
	err      error
}

func (tr *systemdTLSTrace) emit(c net.Conn, channel, event string, s *systemdTLSSession) {
	if tr.err != nil {
		return
	}
	addr, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() || addr.Port <= 0 || addr.Port > 65535 || tr.seq > 4096 {
		tr.err = errors.New("unexpected test connection")
		return
	}
	now := time.Now()
	tr.err = json.NewEncoder(tr.out).Encode(systemdTLSRecord{s.id, addr.Port, channel, event, now.Sub(s.start).Microseconds(), now.UnixMicro()})
}

func (tr *systemdTLSTrace) config(cfg *tls.Config, channel string) (*tls.Config, error) {
	if cfg == nil || cfg.GetConfigForClient != nil || (channel != "setup" && channel != "live") {
		return nil, errors.New("unexpected test TLS configuration")
	}
	clone := cfg.Clone()
	clone.GetConfigForClient = func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		s := tr.sessions[info.Conn]
		if s == nil || s.hello {
			tr.err = errors.New("unexpected ClientHello transition")
		} else {
			s.hello = true
			tr.emit(info.Conn, channel, "hello", s)
		}
		// Keep the original verifier, cipher and certificate requirements.
		return nil, nil
	}
	return clone, nil
}

func (tr *systemdTLSTrace) observer(channel string) func(net.Conn, http.ConnState) {
	return func(c net.Conn, state http.ConnState) {
		if state == http.StateIdle {
			return
		}
		tc, ok := c.(*tls.Conn)
		if !ok {
			tr.mu.Lock()
			tr.err = errors.New("expected TLS listener")
			tr.mu.Unlock()
			return
		}
		raw := tc.NetConn()
		complete := state != http.StateNew && tc.ConnectionState().HandshakeComplete
		tr.mu.Lock()
		defer tr.mu.Unlock()
		s := tr.sessions[raw]
		if state == http.StateNew && s == nil {
			if tr.seq >= 4096 {
				tr.err = errors.New("test trace exhausted")
				return
			}
			tr.seq++
			s = &systemdTLSSession{id: tr.seq, start: time.Now()}
			tr.sessions[raw] = s
			tr.emit(raw, channel, "accept", s)
			return
		}
		if s == nil {
			tr.err = errors.New("missing test connection")
			return
		}
		switch state {
		case http.StateActive:
			if !s.hello || !complete {
				tr.err = errors.New("active before handshake")
				return
			}
			if !s.active {
				s.active = true
				tr.emit(raw, channel, "active", s)
			}
		case http.StateClosed:
			event := "closed"
			switch {
			case !s.hello:
				event = "closed_before_hello"
			case !complete:
				event = "closed_during_handshake"
			case !s.active:
				event = "closed_before_http"
			}
			tr.emit(raw, channel, event, s)
			delete(tr.sessions, raw)
		default:
			tr.err = errors.New("unexpected connection state")
		}
	}
}

func (tr *systemdTLSTrace) finish() error {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.err != nil {
		return tr.err
	}
	if tr.seq == 0 || len(tr.sessions) != 0 {
		return errors.New("incomplete test connection trace")
	}
	return nil
}

func traceSystemdTLS(t *testing.T, ch *hybridRuntime) *systemdTLSTrace {
	t.Helper()
	if os.Getenv("MILVAGO_TEST_SYSTEMD_TLS_TRACE") != "1" {
		return nil
	}
	f, err := os.OpenFile("/tmp/systemd-tls.jsonl", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	tr := &systemdTLSTrace{out: f, sessions: make(map[net.Conn]*systemdTLSSession)}
	t.Cleanup(func() {
		// Server.Close can return before the connection goroutine emits Closed.
		deadline := time.Now().Add(2 * time.Second)
		for tr.finish() != nil && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if err := tr.finish(); err != nil {
			t.Error(err)
		}
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	})
	ch.setup, err = tr.config(ch.setup, "setup")
	if err != nil {
		t.Fatal(err)
	}
	ch.live, err = tr.config(ch.live, "live")
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

// Exercise the observer with a real client and no disk, DB or external network.
// Unlike the systemd run, this small test checks the negotiated group and
// handshake lifecycle independently of the Rust client's suite preference.
func TestSystemdTLSTraceTransitions(t *testing.T) {
	root, signer, _ := testHybridCert(t, nil, nil, "test-root")
	cert, key, _ := testHybridCert(t, root, signer, "private-name")
	roots := x509.NewCertPool()
	roots.AddCert(root)
	var events, serverErrors bytes.Buffer
	trace := &systemdTLSTrace{out: &events, sessions: make(map[net.Conn]*systemdTLSSession)}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.CurveID != tls.X25519MLKEM768 || cs.Version != tls.VersionTLS13 {
				return errors.New("profile")
			}
			return nil
		},
	}
	traced, err := trace.config(cfg, "live")
	if err != nil || cfg.GetConfigForClient != nil || traced.VerifyConnection == nil {
		t.Fatal("configuration changed")
	}
	if _, err := trace.config(traced, "live"); err == nil {
		t.Fatal("existing callback replaced")
	}
	if _, err := trace.config(cfg, "private-name"); err == nil {
		t.Fatal("invalid channel")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		ErrorLog: log.New(&serverErrors, "", 0), ConnState: trace.observer("live"),
		ReadHeaderTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }),
	}
	defer srv.Close()
	go srv.Serve(tls.NewListener(ln, traced))
	for i, expected := range [][]string{
		{"accept", "closed_before_hello"},
		{"accept", "hello", "closed_during_handshake"},
		{"accept", "hello", "closed_before_http"},
		{"accept", "hello", "active", "closed"},
	} {
		c, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		port := c.LocalAddr().(*net.TCPAddr).Port
		if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			c.Close()
		} else {
			name := "127.0.0.1"
			if i == 1 {
				name = "wrong-name.invalid"
			}
			client := tls.Client(c, &tls.Config{ServerName: name, RootCAs: roots, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
			err := client.HandshakeContext(t.Context())
			if i == 1 {
				var mismatch x509.HostnameError
				if !errors.As(err, &mismatch) {
					t.Fatal("expected hostname mismatch", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if i == 3 {
				if _, err := io.WriteString(client, "GET /private-path HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer synthetic-only\r\nConnection: close\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				response, err := io.ReadAll(io.LimitReader(client, 4096))
				if err != nil || !bytes.HasPrefix(response, []byte("HTTP/1.1 204 ")) {
					t.Fatal("missing response", err)
				}
			}
			client.Close()
		}
		deadline := time.Now().Add(3 * time.Second)
		for {
			trace.mu.Lock()
			done := trace.seq == uint64(i+1) && len(trace.sessions) == 0
			trace.mu.Unlock()
			if done {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("unfinished observation")
			}
			time.Sleep(time.Millisecond)
		}
		if err := trace.finish(); err != nil {
			t.Fatal(err)
		}
		trace.mu.Lock()
		raw := bytes.Clone(events.Bytes())
		events.Reset()
		trace.mu.Unlock()
		for _, secret := range []string{"private", "synthetic", "Bearer", "127.0.0.1", "wrong-name", "CERTIFICATE"} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Fatal("trace contains sensitive metadata")
			}
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var last int64
		for _, kind := range expected {
			var row systemdTLSRecord
			if err := dec.Decode(&row); err != nil || row.Channel != "live" || row.ID != uint64(i+1) || row.Event != kind || row.Port != port || row.Elapsed < last || row.Timestamp <= 0 {
				t.Fatal("incorrect trace", err, kind, row)
			}
			last = row.Elapsed
		}
		if dec.Decode(new(systemdTLSRecord)) != io.EOF {
			t.Fatal("extra trace")
		}
		if i == 0 && (!bytes.Contains(serverErrors.Bytes(), []byte("TLS handshake error from 127.0.0.1:")) || !bytes.Contains(serverErrors.Bytes(), []byte(": EOF\n"))) {
			t.Fatal("lost original TLS error")
		}
	}
}

func TestSystemdTLSTraceLimits(t *testing.T) {
	trace := &systemdTLSTrace{out: io.Discard, sessions: make(map[net.Conn]*systemdTLSSession)}
	if trace.finish() == nil {
		t.Fatal("empty trace accepted")
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	tc := tls.Server(a, &tls.Config{MinVersion: tls.VersionTLS13})
	trace.observer("setup")(tc, http.StateNew)
	if trace.err == nil || trace.finish() == nil {
		t.Fatal("non-loopback connection accepted")
	}
	trace.err = nil
	trace.seq = 4096
	trace.observer("live")(tls.Server(b, &tls.Config{MinVersion: tls.VersionTLS13}), http.StateNew)
	if trace.err == nil || len(trace.sessions) != 1 {
		t.Fatal("trace limit ignored")
	}
}
