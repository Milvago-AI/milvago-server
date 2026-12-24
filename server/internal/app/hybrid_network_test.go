package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testHybridCert(t *testing.T, parent *x509.Certificate, signer *mldsa.PrivateKey, name string) (*x509.Certificate, *mldsa.PrivateKey, []byte) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{Subject: pkix.Name{CommonName: name}, SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}
	if parent == nil {
		template.IsCA = true
		template.KeyUsage |= x509.KeyUsageCertSign
		parent = template
		signer = key
	} else {
		template.SerialNumber = big.NewInt(2)
		template.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, private
}

func TestHybridNetwork(t *testing.T) {
	probe := os.Getenv("MILVAGO_TLS_PROBE")
	strictSource := os.Getenv("MILVAGO_TEST_PINNED_PROBE_DIR")
	if probe == "" && strictSource == "" {
		t.Skip("requires Rust probe and disposable PostgreSQL")
	}
	f := newSecurityFixture(t)
	f.p.email = "admin@example.test"
	f.p.subject = "test-owner"
	f.loginOwner(t)
	org := f.session.Organization.ID
	var sealed, profileID string
	if err := f.admin.QueryRow(t.Context(), `SELECT secret_ciphertext,id FROM installer_profiles WHERE organization_id=$1 AND platform IS NULL AND NOT revoked`, org).Scan(&sealed, &profileID); err != nil {
		t.Fatal(err)
	}
	deployment, err := f.a.openShadow(org, "deployment-key:"+org, sealed)
	if err != nil {
		t.Fatal(err)
	}
	root, key, rootKey := testHybridCert(t, nil, nil, "test-root")
	server, _, priv := testHybridCert(t, root, key, "test-server")
	authority, _, caKey := testHybridCert(t, nil, nil, "test-authority")
	seed := make([]byte, 32)
	rand.Read(seed)
	spec := channelSettings{root.Raw, "https://127.0.0.1:1", "https://127.0.0.1:2", "127.0.0.1:1", "127.0.0.1:2", server.Raw, priv, []tenantMaterial{{ID: org, Keyset: "test1", Seed: seed, Certificate: authority.Raw, Key: caKey}}}
	f.a.config.SigningKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{25}, 32))
	invalid := spec
	invalid.Tenants = []tenantMaterial{{ID: org, Keyset: "test1", Seed: seed, Certificate: root.Raw, Key: rootKey}}
	if err := configureChannel(&f.a.config, invalid, bytes.Repeat([]byte{92}, 32)); err == nil {
		t.Fatal("server root reused as a device issuer")
	}
	if err := configureChannel(&f.a.config, spec, seed); err == nil {
		t.Fatal("session secret reused to derive policy keys")
	}
	if err := configureChannel(&f.a.config, spec, bytes.Repeat([]byte{92}, 32)); err != nil {
		t.Fatal(err)
	}
	// This scenario upgrades existing devices through the historical API.
	// TestHybridFleet starts directly on the strict enrollment listener.
	f.a.config.channel.allowLegacy = true
	f.a.config.channel.enrollment = "127.0.0.1:0"
	f.a.config.channel.operational = "127.0.0.1:0"
	var matrix publisherMatrix
	if strictSource != "" && runtime.GOOS == "darwin" && os.Getenv("MILVAGO_TEST_PUBLISHER_MATRIX") != "" {
		matrix = stagePublisherMatrix(t, f.a)
	}
	f.a.registerChannelRoutes()
	var cached, retired atomic.Int32
	var anchors, manifests, downloads atomic.Int32
	handler := f.a.Handler()
	var repairs repairProofCases
	observe := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v5/install/reinstallation" {
			repairs.serve(t, w, r, handler)
			return
		}
		switch {
		case r.URL.Path == "/v2/update/anchor":
			anchors.Add(1)
		case r.URL.Path == "/v2/update":
			manifests.Add(1)
		case strings.HasPrefix(r.URL.Path, "/v2/update/artifact/"):
			downloads.Add(1)
		}
		if r.URL.Path != "/v5/policy" {
			handler.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		if rec.Code == 401 {
			retired.Add(1)
		}
		if rec.Code == 200 && r.Header.Get("X-Milvago-Policy-Digest") != "" {
			var reply policyReply
			if json.Unmarshal(rec.Body.Bytes(), &reply) == nil && string(reply.Document) == "null" && len(reply.Proof) > 0 {
				cached.Add(1)
			}
		}
		w.WriteHeader(rec.Code)
		w.Write(rec.Body.Bytes())
	})
	servers, listeners, err := f.a.AgentListeners(observe)
	if err != nil {
		t.Fatal(err)
	}
	f.a.config.channel.enrollmentURL = "https://" + listeners[0].Addr().String()
	f.a.config.channel.operationalURL = "https://" + listeners[1].Addr().String()
	for i, srv := range servers {
		go srv.Serve(listeners[i])
		defer srv.Close()
	}
	pins := map[string]any{"origin": "https://legacy.invalid", "enrollment": f.a.config.channel.enrollmentURL, "operational": f.a.config.channel.operationalURL, "anchor": root.Raw}
	modeArg := "network"
	if strictSource != "" {
		// The listener ports and CA are generated for this run. Recompile only
		// the test probe, with no inherited database or signing credentials.
		target := os.Getenv("CARGO_TARGET_DIR")
		if !filepath.IsAbs(strictSource) || !filepath.IsAbs(target) {
			t.Fatal("strict probe needs absolute source and isolated CARGO_TARGET_DIR")
		}
		public, err := json.Marshal(pins)
		if err != nil {
			t.Fatal(err)
		}
		build := exec.CommandContext(t.Context(), "cargo", "build", "--locked", "--offline", "--bin", "milvago-hybrid-probe", "-j", "3")
		build.Dir = strictSource
		build.Env = []string{"MILVAGO_HYBRID_BOOTSTRAP=" + string(public)}
		if matrix.Pin != "" {
			build.Env = append(build.Env, "MILVAGO_PUBLISHER_V2="+matrix.Pin)
		}
		for _, k := range []string{"PATH", "HOME", "TMPDIR", "CARGO_PROFILE_DEV_DEBUG", "CARGO_TARGET_DIR", "CARGO_HOME", "RUSTUP_HOME", "SystemRoot", "USERPROFILE", "TEMP", "TMP"} {
			if v, ok := os.LookupEnv(k); ok {
				build.Env = append(build.Env, k+"="+v)
			}
		}
		if result, err := build.CombinedOutput(); err != nil {
			t.Fatalf("strict probe compilation %v %s", err, result)
		}
		probe = filepath.Join(target, "debug", "milvago-hybrid-probe")
		modeArg = "network-pinned"
	}
	modes := []string{"direct", "connect"}
	if strictSource != "" && runtime.GOOS == "darwin" {
		modes = append(modes, "macos-admission")
	}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			var device securityDevice
			macAdmission := mode == "macos-admission"
			var installation string
			if macAdmission {
				// Start with just an installation UUID. The probe must get
				// its identity from the real /v2/install exchange.
				if err := f.admin.QueryRow(t.Context(), "SELECT gen_random_uuid()::text").Scan(&installation); err != nil {
					t.Fatal(err)
				}
				device.ID = installation
			} else {
				device = f.testEnrollAndPolicy(t)
				if matrix.Pin != "" {
					if _, err := f.admin.Exec(t.Context(), "UPDATE devices SET platform='linux' WHERE id=$1 AND organization_id=$2", device.ID, org); err != nil {
						t.Fatal(err)
					}
				}
			}
			var proxy any
			var tunnels atomic.Int32
			if mode == "connect" {
				server := newHybridTestProxy(listeners, &tunnels)
				defer server.Close()
				proxy = server.URL
			}
			if !macAdmission {
				profile := f.call("GET", "/v5/profile", nil, nil, "", "", device.Credential)
				requireHTTP(t, profile, 200)
			}
			// Provision the previous generation before asking the live, mutually
			// authenticated server for the replacement policy keys.
			priorKeys, err := newPolicyIssuer(org, "test0", seed)
			if err != nil {
				t.Fatal(err)
			}
			pub := f.a.policyKey(org).Public().(ed25519.PublicKey)
			slh, err := priorKeys.slh.PublicKey().MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			ch := f.a.config.channel
			prior, err := json.Marshal([]any{"milvago/channel/v1", device.ID, time.Now().Add(-time.Minute).Unix(), map[string]any{
				"enrollment": ch.enrollmentURL, "operational": ch.operationalURL, "anchor": ch.anchor, "organization": org,
				"edition": Edition, "keyset": "test0", "durable": priorKeys.durable.Public().(ed25519.PublicKey),
				"online": priorKeys.online.Public().(ed25519.PublicKey), "slh": slh, "ml": priorKeys.ml.PublicKey().Bytes()}})
			if err != nil {
				t.Fatal(err)
			}
			previousProfile := map[string][]byte{"payload": prior, "signature": ed25519.Sign(f.a.policyKey(org), prior)}
			raw, err := json.Marshal([]any{pins, pub, device.ID, device.Credential, proxy, string(deployment), profileID, Edition, previousProfile})
			if err != nil {
				t.Fatal(err)
			}
			requireHTTP(t, f.call("POST", "/v5/install/reinstallation", map[string]string{"device_id": device.ID, "deployment_key": string(deployment)}, nil, "", "", device.Credential), 401)
			var stdin bytes.Buffer
			binary.Write(&stdin, binary.BigEndian, uint32(len(raw)))
			stdin.Write(raw)
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, probe, modeArg, mode)
			// The probe receives all device inputs over its private pipe.
			// Keep database credentials and service settings out of its environment.
			cmd.Env = []string{"MILVAGO_TEST_REPAIR_PROOFS=1"}
			if matrix.Pin != "" {
				cmd.Env = append(cmd.Env, "MILVAGO_TEST_OLD_RELEASE="+matrix.Previous, "MILVAGO_TEST_NEW_RELEASE="+matrix.Active)
			}
			for _, k := range []string{"TMPDIR", "TMP", "TEMP", "SystemRoot", "MILVAGO_TLS_LOAD"} {
				if v, ok := os.LookupEnv(k); ok {
					cmd.Env = append(cmd.Env, k+"="+v)
				}
			}
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var diagnostics bytes.Buffer
			cmd.Stderr = &diagnostics
			repairBefore := repairs.count()
			cachedBefore, retiredBefore := cached.Load(), retired.Load()
			anchorsBefore, manifestsBefore, downloadsBefore := anchors.Load(), manifests.Load(), downloads.Load()
			activatedBefore, documentsBefore, proofsBefore := f.a.crypto.certActivated.Load(), f.a.crypto.configSent.Load(), f.a.crypto.proofOnly.Load()
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					cancel()
					cmd.Wait()
				}
			}()
			if _, err = stdin.WriteTo(in); err != nil {
				t.Fatal(err)
			}
			if macAdmission {
				// Read only the public UUID, never the temporary bearer.
				var id [36]byte
				if _, err = io.ReadFull(out, id[:]); err != nil {
					cancel()
					cmd.Wait()
					t.Fatalf("Mac enrollment incomplete %v %s", err, diagnostics.String())
				}
				var stored string
				err = f.admin.QueryRow(ctx, `SELECT i.device_id FROM installer_installations i JOIN devices d ON d.id=i.device_id AND d.organization_id=i.organization_id
                    WHERE i.organization_id=$1 AND i.profile_id=$2 AND i.installation_id=$3 AND d.platform='macos' AND d.status='pending' AND i.credential_ciphertext<>''`, org, profileID, installation).Scan(&stored)
				if err != nil || stored != string(id[:]) || !uuidPattern.MatchString(stored) {
					t.Fatal("unbound Mac installation", err)
				}
				device.ID = stored
				requireHTTP(t, f.call("POST", "/api/devices/"+stored+"/approve", nil, f.sessionCookie, f.session.CSRF, f.config.AppURL, ""), 200)
				if _, err = in.Write([]byte{1}); err != nil {
					t.Fatal(err)
				}
			}
			var n uint32
			if err = binary.Read(out, binary.BigEndian, &n); err != nil || n < 1 || n > 32768 {
				cancel()
				cmd.Wait()
				t.Fatalf("missing recovery request %v %s", err, diagnostics.String())
			}
			data := make([]byte, n)
			if _, err = io.ReadFull(out, data); err != nil {
				t.Fatal(err)
			}
			var recovery map[string]string
			if json.Unmarshal(data, &recovery) != nil || len(recovery) != 4 || recovery["device_id"] != device.ID || recovery["organization_id"] != org {
				t.Fatal("invalid recovery request")
			}
			recovery["reason"] = "synthetic certificate recovery"
			recoverDevice := func(code int) []byte {
				response := f.call("POST", "/api/devices/"+device.ID+"/certificate/recover", recovery, f.sessionCookie, f.session.CSRF, f.a.config.AppURL, "")
				requireHTTP(t, response, code)
				return response.Body.Bytes()
			}
			setMFA := func(fresh bool) {
				if _, err := f.admin.Exec(ctx, "UPDATE sessions SET mfa=$1,mfa_verified_at=CASE WHEN $1 THEN now() ELSE NULL END WHERE token_hash=$2", fresh, hash(f.sessionCookie.Value)); err != nil {
					t.Fatal(err)
				}
			}
			detail := f.call("GET", "/api/devices?device_id="+device.ID, nil, f.sessionCookie, "", f.a.config.AppURL, "")
			requireHTTP(t, detail, 200)
			if !strings.Contains(detail.Body.String(), `"certificate_recovery":true`) || strings.Contains(detail.Body.String(), recovery["previous_sha384"]) {
				t.Fatal("expected recovery capability only")
			}
			setMFA(false)
			recoverDevice(403)
			setMFA(true)
			recovery["organization_id"] = "00000000-0000-4000-8000-000000000001"
			recoverDevice(400)
			recovery["organization_id"] = org
			previous := recovery["previous_sha384"]
			recovery["previous_sha384"] = strings.Repeat("A", 64)
			recoverDevice(409)
			recovery["previous_sha384"] = previous
			issued := recoverDevice(201)
			if err = binary.Write(in, binary.BigEndian, uint32(len(issued))); err != nil {
				t.Fatal(err)
			}
			if _, err = in.Write(issued); err != nil {
				t.Fatal(err)
			}
			in.Close()
			output, err := io.ReadAll(io.LimitReader(out, 1024))
			if err != nil {
				t.Fatal(err)
			}
			if err = cmd.Wait(); err != nil {
				t.Fatalf("probe %v: %s", err, diagnostics.String())
			}
			if repairs.count()-repairBefore != 6 {
				t.Fatal("missing confirmation proof cases")
			}
			t.Log("reinstallation: rejected bare envelope, missing proof, changed Ed25519, changed ML-DSA and replay; accepted fresh proof")
			recoverDevice(409)
			var audits int
			if err = f.admin.QueryRow(ctx, `SELECT count(*) FROM audit WHERE organization_id=$1 AND action='device.certificate.recover' AND target=$2`, org, device.ID).Scan(&audits); err != nil || audits != 1 {
				t.Fatal("invalid recovery audit count", err)
			}
			if matrix.Pin != "" {
				want := int32(1)
				if macAdmission {
					want = 0
				}
				if anchors.Load()-anchorsBefore != 1 || manifests.Load()-manifestsBefore != want || downloads.Load()-downloadsBefore != want {
					t.Fatal("missing or repeated authenticated publisher requests")
				}
				t.Logf("verified publisher transition, %d release manifest and artifact", want)
			}
			if mode == "connect" && tunnels.Load() < 3 {
				t.Fatal("missing CONNECT tunnel")
			}
			fields := strings.Fields(string(output))
			expected := int32(2)
			// The retained installer has already fetched the first policy
			// before the service starts polling its proof-only endpoint.
			if mode == "macos-admission" {
				expected++
			}
			if os.Getenv("MILVAGO_TLS_LOAD") == "1" {
				if len(fields) != 5 {
					t.Fatal("missing proof timings")
				}
				for _, field := range fields[1:] {
					if _, err := strconv.ParseUint(field, 10, 64); err != nil {
						t.Fatal("invalid duration")
					}
				}
				t.Logf("32 authenticated refreshes, concurrency 4, p50=%sms p95=%sms max=%sms wall=%sms", fields[1], fields[2], fields[3], fields[4])
				expected += 32
			} else if len(fields) != 1 {
				t.Fatal("missing revision")
			}
			if cached.Load()-cachedBefore != expected || retired.Load()-retiredBefore != 2 {
				t.Fatalf("expected %d cached and 2 retired, got %d cached and %d retired with %d full documents", expected, cached.Load()-cachedBefore, retired.Load()-retiredBefore, f.a.crypto.configSent.Load()-documentsBefore)
			}
			if f.a.crypto.certActivated.Load()-activatedBefore != 3 || f.a.crypto.configSent.Load()-documentsBefore != 1 || f.a.crypto.proofOnly.Load()-proofsBefore != uint64(expected) {
				t.Fatal("wrong committed channel metrics")
			}
			rev, err := strconv.ParseInt(fields[0], 10, 64)
			if err != nil || rev <= 0 {
				t.Fatal("missing validated revision")
			}
			var valid bool
			err = f.admin.QueryRow(ctx, `SELECT signed_revision=revision AND signed_revision=$2 AND octet_length(signed_pair)=29856 FROM dlp_device_policy_versions WHERE device_id=$1`, device.ID, rev).Scan(&valid)
			if err != nil || !valid {
				t.Fatal("missing durable signatures", err)
			}
			if macAdmission {
				var erased bool
				err = f.admin.QueryRow(ctx, `SELECT credential_ciphertext='' FROM installer_installations WHERE organization_id=$1 AND device_id=$2 AND installation_id=$3`, org, device.ID, installation).Scan(&erased)
				if err != nil || !erased {
					t.Fatal("Mac bootstrap bearer retained after activation", err)
				}
			} else {
				requireHTTP(t, f.call("GET", "/v1/policy", nil, nil, "", "", device.Credential), 401)
			}
		})
	}
}

func newHybridTestProxy(listeners []net.Listener, tunnels *atomic.Int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || (r.Host != listeners[0].Addr().String() && r.Host != listeners[1].Addr().String()) || r.Header.Get("Authorization") != "" {
			w.WriteHeader(403)
			return
		}
		upstream, err := net.DialTimeout("tcp", r.Host, time.Second)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		defer upstream.Close()
		client, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		tunnels.Add(1)
		io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
		go io.Copy(upstream, buf)
		io.Copy(client, upstream)
	}))

}
