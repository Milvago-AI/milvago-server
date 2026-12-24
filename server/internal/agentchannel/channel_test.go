package agentchannel

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestStrictTransport(t *testing.T) {
	ok := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, CipherSuite: tls.TLS_AES_256_GCM_SHA384}
	if err := verifyTransport(ok); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*tls.ConnectionState){
		func(c *tls.ConnectionState) { c.Version = tls.VersionTLS12 },
		func(c *tls.ConnectionState) { c.CurveID = tls.X25519 },
		func(c *tls.ConnectionState) { c.CipherSuite = tls.TLS_AES_128_GCM_SHA256 },
		func(c *tls.ConnectionState) { c.DidResume = true },
	} {
		cs := ok
		change(&cs)
		if verifyTransport(cs) == nil {
			t.Fatal("accepted a different profile")
		}
	}
	if _, err := Device(ok, time.Now()); err == nil {
		t.Fatal("missing peer chain accepted")
	}
}

func issue(t *testing.T, parent *x509.Certificate, signer *mldsa.PrivateKey, usage x509.ExtKeyUsage) (*x509.Certificate, *mldsa.PrivateKey) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(int64(usage) + 1),
		Subject:      pkix.Name{CommonName: "qualification"},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
	}
	if parent == nil {
		template.IsCA = true
		template.KeyUsage |= x509.KeyUsageCertSign
		parent, signer = template, key
	} else {
		template.ExtKeyUsage = []x509.ExtKeyUsage{usage}
		if usage == x509.ExtKeyUsageServerAuth {
			template.DNSNames = []string{"agent.example.test"}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestDeviceLifetimeAndPurpose(t *testing.T) {
	root, key := issue(t, nil, nil, 0)
	client, _ := issue(t, root, key, x509.ExtKeyUsageClientAuth)
	server, _ := issue(t, root, key, x509.ExtKeyUsageServerAuth)
	cs := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, CipherSuite: tls.TLS_AES_256_GCM_SHA384,
		VerifiedChains: [][]*x509.Certificate{{client, root}}}
	if _, err := Device(cs, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := Device(cs, client.NotAfter); err == nil {
		t.Fatal("expired client accepted")
	}
	mixed := *client
	mixed.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4, 5}}
	cs.VerifiedChains[0][0] = &mixed
	if _, err := Device(cs, time.Now()); err == nil {
		t.Fatal("unknown additional client purpose accepted")
	}
	cs.VerifiedChains[0][0] = server
	if _, err := Device(cs, time.Now()); err == nil {
		t.Fatal("wrong EKU accepted")
	}
}

// Exchange TLS records over pipes so this test never opens a listening port.
// All roots and credentials exist only for this process.
func TestRustInterop(t *testing.T) {
	path := os.Getenv("MILVAGO_TLS_PROBE")
	if path == "" {
		t.Skip("set MILVAGO_TLS_PROBE to the compiled Rust qualification binary")
	}
	serverRoot, serverKey := issue(t, nil, nil, 0)
	org, orgKey := issue(t, nil, nil, 0)
	other, _ := issue(t, nil, nil, 0)
	leaf, key := issue(t, serverRoot, serverKey, x509.ExtKeyUsageServerAuth)
	client, deviceKey := issue(t, org, orgKey, x509.ExtKeyUsageClientAuth)
	secret, err := x509.MarshalPKCS8PrivateKey(deviceKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	server := tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}
	// The probe maps distinct rustls errors to exit codes. A panic or an
	// unrelated I/O failure must never count as a successful negative test.
	for _, scenario := range []struct {
		mode      string
		rejection int
	}{
		{"operational", 0}, {"enrollment", 0},
		{"expired-anchor", 27}, {"missing-server-usage", 26},
		{"mixed-server-usage", 26}, {"missing-signing-usage", 26},
		{"missing-device", 20}, {"wrong-organization", 25},
		{"wrong-origin", 22}, {"wrong-name", 23}, {"classical-only", 24},
	} {
		mode := scenario.mode
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			issuer := org
			if mode == "wrong-organization" {
				issuer = other
			}
			cfg, verifier, err := Operational(server, []Issuer{{Certificate: issuer, Organization: "test"}})
			if err != nil || cfg.ClientCAs != nil || cfg.VerifyConnection == nil {
				t.Fatal("invalid private issuer verification", err)
			}
			if mode == "enrollment" || mode == "expired-anchor" {
				cfg, err = Enrollment(server)
			}
			if err != nil {
				t.Fatal(err)
			}
			if mode == "classical-only" {
				cfg.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			probeMode := mode
			// Test the agent independently of the server configuration checks.
			// Keep the DNS name, issuer and handshake key valid in every case.
			altered := *leaf
			switch mode {
			case "expired-anchor":
				altered.NotAfter = serverRoot.NotAfter.Add(3 * time.Hour)
			case "missing-server-usage":
				altered.ExtKeyUsage = nil
				probeMode = "operational"
			case "mixed-server-usage":
				altered.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
				probeMode = "operational"
			case "missing-signing-usage":
				altered.KeyUsage = 0
				probeMode = "operational"
			}
			if mode == "expired-anchor" || probeMode != mode {
				der, err := x509.CreateCertificate(rand.Reader, &altered, serverRoot, key.Public(), serverKey)
				if err != nil {
					t.Fatal(err)
				}
				cfg.Certificates[0].Certificate = [][]byte{der}
				cfg.Certificates[0].Leaf = nil
			}
			root := serverRoot
			if mode == "wrong-origin" {
				root = other
			}
			var input bytes.Buffer
			for _, b := range [][]byte{root.Raw, client.Raw, secret} {
				if err := binary.Write(&input, binary.BigEndian, uint32(len(b))); err != nil {
					t.Fatal(err)
				}
				input.Write(b)
			}
			defer clear(input.Bytes())
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			deadline, _ := ctx.Deadline()
			if err := a.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(ctx, path, probeMode)
			// The probe receives all device inputs over its private pipe.
			// Keep database credentials and service settings out of its environment.
			cmd.Env = []string{}
			for _, k := range []string{"TMPDIR", "TMP", "TEMP", "SystemRoot", "MILVAGO_TLS_LOAD"} {
				if v, ok := os.LookupEnv(k); ok {
					cmd.Env = append(cmd.Env, k+"="+v)
				}
			}
			cmd.Stdin = io.MultiReader(&input, b)
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			cmd.Stderr = os.Stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			// A TLS 1.3 client may send its Finished and ping before it
			// receives a certificate rejection. Keep the return path alive
			// until the client consumes the alert and closes its output.
			copied := make(chan error, 1)
			go func() {
				_, copyErr := io.Copy(b, stdout)
				a.Close()
				copied <- copyErr
			}()
			conn := tls.Server(a, cfg)
			err = conn.HandshakeContext(ctx)
			if err == nil {
				cs := conn.ConnectionState()
				if scenario.rejection != 0 || verifyTransport(cs) != nil {
					t.Error("unexpected negotiated profile")
				}
				if mode == "operational" {
					pin, err := verifier.Verify(cs, time.Now())
					if err != nil || pin.Issuer != sha512.Sum384(org.Raw) || pin.Leaf != sha512.Sum384(client.Raw) {
						t.Error("wrong authenticated device binding")
					}
				} else if len(cs.PeerCertificates) != 0 {
					t.Error("unexpected client certificate")
				}
				var msg [4]byte
				if _, err = io.ReadFull(conn, msg[:]); err == nil && string(msg[:]) == "ping" {
					_, err = conn.Write([]byte("pong"))
				} else {
					t.Error("missing authenticated probe")
				}
			}
			// Drain only the remaining bounded TLS records, never use
			// transport shutdown as evidence for the expected rejection.
			_, drainErr := io.CopyN(io.Discard, a, 64<<10)
			a.Close()
			copyErr := <-copied
			runErr := cmd.Wait()
			if copyErr != nil || (!errors.Is(drainErr, io.ErrClosedPipe) && !errors.Is(drainErr, io.EOF)) {
				t.Fatalf("unexpected probe shutdown: copy %v, drain %v", copyErr, drainErr)
			}
			if mode == "wrong-organization" {
				var unknown x509.UnknownAuthorityError
				if !errors.As(err, &unknown) {
					t.Fatalf("expected untrusted issuer, got %v", err)
				}
			}
			if ctx.Err() != nil {
				t.Fatal(ctx.Err())
			}
			if scenario.rejection == 0 {
				if err != nil || runErr != nil {
					t.Fatalf("handshake %v, client %v", err, runErr)
				}
			} else if err == nil || runErr == nil || cmd.ProcessState.ExitCode() != scenario.rejection {
				t.Fatalf("expected TLS rejection %d, handshake %v, client %v", scenario.rejection, err, runErr)
			}
		})
	}
}
