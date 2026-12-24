package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"milvago/server/internal/agentchannel"
)

// Pin only the test administrator session. All runtime requests retain
// their own identities and their normal transaction-local access checks.
func systemdOwner(t *testing.T, f *securityFixture) *pgxpool.Conn {
	t.Helper()
	return systemdOrganization(t, f, f.session.Organization.ID)
}

func systemdOrganization(t *testing.T, f *securityFixture, org string) *pgxpool.Conn {
	t.Helper()
	ctx := t.Context()
	if !uuidPattern.MatchString(org) {
		t.Fatal("missing fixture organization")
	}
	conn, err := f.admin.Acquire(ctx)
	if err != nil {
		t.Fatal("cannot acquire fixture administrator connection")
	}
	t.Cleanup(conn.Release)
	var selected string
	if err := conn.QueryRow(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, org).Scan(&selected); err != nil || selected != org {
		t.Fatal("cannot bind fixture administrator to organization")
	}
	return conn
}

func requireIsolatedSystemdFixture(t *testing.T) {
	t.Helper()
	// The shared integration fixture recreates schemas. Accept only the
	// two ephemeral Docker DSNs produced by the systemd harness.
	if _, e := os.Stat("/.dockerenv"); e != nil || os.Geteuid() != 65534 {
		t.Fatal("requires isolated test container")
	}
	for key, role := range map[string]string{"TEST_DATABASE_URL": "runtime", "TEST_MIGRATION_DATABASE_URL": "migration"} {
		if !regexp.MustCompile("^postgres://milvago_" + role + ":[0-9a-f]{64}@127[.]0[.]0[.]1:5432/milvago_test[?]sslmode=disable$").MatchString(os.Getenv(key)) {
			t.Fatal("unexpected disposable database profile")
		}
	}
	interfaces, e := net.Interfaces()
	if e != nil {
		t.Fatal(e)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 {
			t.Fatal("unexpected network access")
		}
	}
}

// Replacing the sole connection drops the test owner's session settings.
// A lengthy guest boot can exceed the pool's idle connection lifetime.
func TestSystemdFixtureOrganization(t *testing.T) {
	if os.Getenv("MILVAGO_TEST_SYSTEMD") != "1" {
		t.Skip("requires isolated Linux fixture")
	}
	requireIsolatedSystemdFixture(t)
	f := newSecurityFixture(t)
	f.p.email = "admin@example.test"
	f.p.subject = "test-owner"
	f.loginOwner(t)
	ctx := t.Context()
	org := f.session.Organization.ID
	const query = `SELECT count(*) FROM installer_profiles WHERE organization_id=$1 AND platform IS NULL AND NOT revoked`
	var original, hidden, visible int
	if err := f.admin.QueryRow(ctx, query, org).Scan(&original); err != nil || original != 1 {
		t.Fatal("missing initial profile")
	}
	f.admin.Reset()
	if err := f.admin.QueryRow(ctx, query, org).Scan(&hidden); err != nil || hidden != 0 {
		t.Fatal("unscoped connection must not see the profile")
	}
	admin := systemdOwner(t, f)
	if err := admin.QueryRow(ctx, query, org).Scan(&visible); err != nil || visible != original {
		t.Fatal("fixture lost organization after pool reset")
	}
}

// TestHybridSystemd is driven by the isolated Linux VM harness. Only the
// disposable container's loopback is visible to QEMU at 10.0.2.2.
func TestHybridSystemd(t *testing.T) {
	if os.Getenv("MILVAGO_TEST_SYSTEMD") != "1" {
		t.Skip("requires isolated two-boot Linux fixture")
	}
	requireIsolatedSystemdFixture(t)
	const out = "/tmp/systemd-test"
	if err := os.Mkdir(out, 0700); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(out)
	ctx := t.Context()
	f := newSecurityFixture(t)
	console := os.Getenv("MILVAGO_TEST_SYSTEMD_CONSOLE") == "1"
	var org string
	manual := os.Getenv("MILVAGO_TEST_SYSTEMD_APPROVE") == "1"
	if manual && !console {
		t.Fatal("browser approval requires the console")
	}
	pending := make(chan string, 1)
	var ui *rpmBrowser
	if manual {
		ui = &rpmBrowser{}
	}
	if console {
		if os.Getenv("MILVAGO_TEST_SYSTEMD_OFFLINE_RETIRE") != "1" {
			t.Fatal("console test requires offline retirement")
		}
		// Reserve the initial owner login for Firefox and the disposable Keycloak realm.
		if err := f.admin.QueryRow(ctx, "SELECT id FROM organizations WHERE (SELECT count(*) FROM organizations)=1").Scan(&org); err != nil {
			t.Fatal("expected a single test organization")
		}
		if err := f.a.ensureDeploymentKeys(ctx); err != nil {
			t.Fatal("failed to prepare deployment profile")
		}
	} else {
		f.p.email = "admin@example.test"
		f.p.subject = "test-owner"
		f.loginOwner(t)
		org = f.session.Organization.ID
	}
	admin := systemdOrganization(t, f, org)
	var sealed, profile string
	if err := admin.QueryRow(ctx, `SELECT secret_ciphertext,id FROM installer_profiles WHERE organization_id=$1 AND platform IS NULL AND NOT revoked`, org).Scan(&sealed, &profile); err != nil {
		t.Fatal(err)
	}
	deployment, err := f.a.openShadow(org, "deployment-key:"+org, sealed)
	if err != nil || len(deployment) != 43 {
		t.Fatal("missing deployment key")
	}
	root, key, _ := testHybridCert(t, nil, nil, "test-root")
	leaf, _, priv := testHybridCert(t, root, key, "test-server")
	leaf.IPAddresses = []net.IP{net.IPv4(10, 0, 2, 2)}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, root, leaf.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	issuer, _, issuerKey := testHybridCert(t, nil, nil, "test-tenant")
	seed := make([]byte, 32)
	rand.Read(seed)
	spec := channelSettings{root.Raw, "https://10.0.2.2:18443", "https://10.0.2.2:18444", "127.0.0.1:18443", "127.0.0.1:18444", raw, priv, []tenantMaterial{{ID: org, Keyset: "systemd1", Seed: seed, Certificate: issuer.Raw, Key: issuerKey}}}
	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.a.config.SigningKey = signingKey
	session := make([]byte, 32)
	rand.Read(session)
	if err := configureChannel(&f.a.config, spec, session); err != nil {
		t.Fatal(err)
	}
	if f.a.config.channel.allowLegacy {
		t.Fatal("legacy routes enabled")
	}
	write := func(name string, v any) {
		data, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(out, name), data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	const origin = "https://legacy.invalid"
	write("pins", map[string]any{"origin": origin, "enrollment": spec.EnrollmentURL, "operational": spec.OperationalURL, "anchor": root.Raw})
	waitFor := func(name string) {
		t.Helper()
		for {
			_, err := os.Stat("/run/systemd-test-" + name)
			if err == nil {
				return
			}
			if !os.IsNotExist(err) {
				t.Fatal(err)
			}
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
	releaseKey := signingKey.Public().(ed25519.PublicKey)
	var candidate UpdateManifest
	campaign := os.Getenv("MILVAGO_TEST_SYSTEMD_CAMPAIGN") == "1"
	if campaign {
		if os.Getenv("MILVAGO_TEST_SYSTEMD_MODE") != "portable" {
			t.Fatal("campaign requires portable installation")
		}
		fmt.Println("SYSTEMD_PINS")
		waitFor("published")
		dir := filepath.Join(out, "offer")
		read := func(name string) string {
			t.Helper()
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			return string(raw)
		}
		t.Setenv("MILVAGO_INSTALLER_DIRECTORY", dir)
		t.Setenv("MILVAGO_UPDATE_PUBLIC_KEY", read("public"))
		t.Setenv("MILVAGO_PUBLISHER_V2", read("publisher"))
		t.Setenv("MILVAGO_PREVIOUS_UPDATE_PUBLIC_KEY", "")
		t.Setenv("MILVAGO_EXPORT_CA_FILE", "")
		if err := loadTrustConfig(&f.a.config); err != nil {
			t.Fatal(err)
		}
		releaseKey = f.a.config.UpdatePublicKey
		_, candidate, err = f.a.readUpdateManifest(Edition, "linux")
		initial := os.Getenv("MILVAGO_TEST_AGENT_VERSION")
		if err != nil || !versionPattern.MatchString(initial) || !versionNewer(candidate.Version, initial) || candidate.Version != os.Getenv("MILVAGO_TEST_NEXT_VERSION") || !f.a.releaseArtifactReady(candidate) {
			t.Fatalf("unverified fixture release: %v", err)
		}
	}
	f.a.registerChannelRoutes()
	handler := f.a.Handler()
	var mu sync.Mutex
	var cert [48]byte
	var device string
	// Opt in only for disposable RPMs. One on-demand collection should
	// survive a lost final response and a complete guest reboot.
	receipts := os.Getenv("MILVAGO_TEST_SYSTEMD_RECEIPT") == "1"
	retire := os.Getenv("MILVAGO_TEST_SYSTEMD_RETIRE") == "1"
	offline := os.Getenv("MILVAGO_TEST_SYSTEMD_OFFLINE_RETIRE") == "1"
	if offline && (!receipts || retire) {
		t.Fatal("offline retirement requires the portable receipt fixture and a separate boot")
	}
	if retire && !receipts {
		t.Fatal("retirement requires the portable receipt fixture")
	}
	delayed := os.Getenv("MILVAGO_TEST_SYSTEMD_DISCOVERY_DELAY") == "1"
	if delayed && !receipts {
		t.Fatal("delayed discovery requires the two-boot receipt fixture")
	}
	// Only the rebooted RPM receives the controlled delay. Track both paths
	// independently and do not hold the fixture lock across the wait.
	const delay = 3500 * time.Millisecond
	elapsed := make(map[string]time.Duration)
	if receipts {
		if campaign || os.Getenv("MILVAGO_TEST_SYSTEMD_MODE") != "portable" {
			t.Fatal("receipt test requires the two-boot portable fixture")
		}
		if _, err := admin.Exec(ctx, `INSERT INTO discovery_settings(organization_id,revision,configuration)
            VALUES($1,700,'{"host":true,"interval_seconds":3600}')
            ON CONFLICT(organization_id) DO UPDATE SET revision=700,configuration=excluded.configuration`, org); err != nil {
			t.Fatal("cannot enable fixture discovery")
		}
	}
	var runID string
	var lostHash [32]byte
	var lostPage, recovered, lostCount int
	var lostSequence int64
	var scanStamp time.Time
	var installs, activations, policies, beats, confirmations int
	var offers, downloads, currentChecks, cuts int
	phases := []string{"first", "second"}
	interrupt := os.Getenv("MILVAGO_TEST_SYSTEMD_INTERRUPT") == "1"
	rollback := os.Getenv("MILVAGO_TEST_SYSTEMD_ROLLBACK") == "1"
	if rollback && (!campaign || interrupt) {
		t.Fatal("rollback requires a complete signed transfer")
	}
	if interrupt {
		if !campaign {
			t.Fatal("interruption requires signed campaign")
		}
		phases = append([]string{"interrupted"}, phases...)
	}
	// A transfer is counted even when its HTTP body is cut short. The
	// API audits authorization before streaming. The next boot is the
	// only one allowed to retry an interrupted delivery.
	var retry bool
	var resumed bool
	var invalid bool
	var retired bool
	var denied, discoveryDenied, agentDenied int
	observe := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var page discoveryReport
		var pageHash [32]byte
		isReport := receipts && r.URL.Path == "/v1/discovery/reports"
		if isReport {
			raw, readErr := io.ReadAll(io.LimitReader(r.Body, (128<<10)+1))
			if readErr != nil || len(raw) > 128<<10 || json.Unmarshal(raw, &page) != nil {
				t.Error("invalid guest discovery request")
				http.Error(w, "invalid report", 400)
				return
			}
			pageHash = sha256.Sum256(raw)
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		if delayed && rec.Code == http.StatusOK && (r.URL.Path == "/v1/discovery/policy" || isReport) {
			mu.Lock()
			_, seen := elapsed[r.URL.Path]
			wait := resumed && !seen
			if wait {
				elapsed[r.URL.Path] = 0
			}
			mu.Unlock()
			if wait {
				start := time.Now()
				select {
				case <-r.Context().Done():
					t.Error("device disconnected before delayed discovery response")
					return
				case <-time.After(delay):
				}
				mu.Lock()
				elapsed[r.URL.Path] = time.Since(start)
				mu.Unlock()
			}
		}
		mu.Lock()
		defer mu.Unlock()
		pin, mtls := r.Context().Value(verifiedDevicePin{}).(agentchannel.Pin)
		_, setup := r.Context().Value(enrollmentTransport{}).(bool)
		if setup == mtls || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.CurveID != tls.X25519MLKEM768 || (resumed && setup) {
			invalid = true
		}
		if mtls {
			if pin.Issuer != sha512.Sum384(issuer.Raw) || pin.Leaf == [48]byte{} || (cert != [48]byte{} && pin.Leaf != cert) {
				invalid = true
			}
			cert = pin.Leaf
		}
		path := r.URL.Path
		t.Logf("resume=%t mTLS=%t %s status=%d", resumed, mtls, path, rec.Code)
		// On the last boot the normal handler must deny every request.
		// Forward its response unchanged, including unexpected successes.
		if retired {
			if !resumed || !mtls || setup || rec.Code != http.StatusUnauthorized {
				invalid = true
				t.Error("unexpected authorization result on retired boot")
			} else {
				denied++
				switch path {
				case "/v1/discovery/policy", "/v1/discovery/reports":
					discoveryDenied++
				case "/v2/heartbeat", "/v5/policy":
					agentDenied++
				}
			}
			for key, values := range rec.Header() {
				for _, value := range values {
					w.Header().Add(key, value)
				}
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			return
		}
		if campaign {
			switch path {
			case "/v2/update":
				if !mtls || r.Method != http.MethodGet {
					invalid = true
				}
				switch rec.Code {
				case http.StatusOK:
					offers++
					// An old process restarted after rollback still sees the offer.
					// The root applier must throttle it on both starts.
					if rollback && downloads == 1 {
						if offers > 4 {
							invalid = true
						}
					} else if (resumed && !retry) || downloads != cuts || offers > 2*(cuts+1) {
						invalid = true
					}
				case http.StatusNoContent:
					currentChecks++
					if downloads != cuts+1 {
						invalid = true
					}
				default:
					invalid = true
				}
			case candidate.Artifact:
				downloads++
				if !mtls || (resumed && !retry) || offers != 2*downloads || downloads != cuts+1 || rec.Code != http.StatusOK || r.Method != http.MethodGet || fmt.Sprintf("%x", sha256.Sum256(rec.Body.Bytes())) != candidate.SHA256 {
					invalid = true
				}
			}
		}
		if rec.Code >= 200 && rec.Code < 300 {
			switch path {
			case "/v2/install":
				installs++
				var reply struct {
					ID string `json:"device_id"`
				}
				if !setup || json.Unmarshal(rec.Body.Bytes(), &reply) != nil || !uuidPattern.MatchString(reply.ID) || installs != 1 {
					invalid = true
					break
				}
				device = reply.ID
				if receipts {
					if err := admin.QueryRow(ctx, `INSERT INTO discovery_runs(organization_id,device_id,status)
                        VALUES($1,$2,'pending') RETURNING id::text`, org, device).Scan(&runID); err != nil {
						invalid = true
						t.Error("cannot schedule fixture collection")
					}
				}
				if manual {
					if installs != 1 || !ui.pending(t, admin, org, device, profile, sealed) {
						invalid = true
						t.Error("expected a pending installation before browser approval")
						break
					}
					pending <- device
					break
				}
				// Older fixtures simulate the console decision for this installation.
				rows, e := admin.Exec(ctx, `UPDATE devices d SET status='approved' FROM installer_installations i WHERE d.organization_id=$1 AND d.id=$2 AND d.platform='linux' AND i.organization_id=d.organization_id AND i.device_id=d.id AND i.profile_id=$3 AND d.status IN ('pending','approved')`, org, device, profile)
				if e != nil || rows.RowsAffected() != 1 {
					invalid = true
					t.Log("unexpected installation binding")
				}
			case "/v5/certificates/activate":
				activations++
				if !mtls || activations != 1 {
					invalid = true
				}
			case "/v5/install/reinstallation":
				confirmations++
				var delivery struct {
					Proof [3][]byte `json:"proof"`
				}
				if !resumed || !mtls || confirmations != 1 || json.Unmarshal(rec.Body.Bytes(), &delivery) != nil || len(delivery.Proof[1]) != ed25519.SignatureSize || len(delivery.Proof[2]) == 0 {
					invalid = true
				}
			case "/v5/policy":
				var reply policyReply
				if !mtls || json.Unmarshal(rec.Body.Bytes(), &reply) != nil || len(reply.Proof) == 0 || (!resumed && policies == 0 && (len(reply.Document) == 0 || bytes.Equal(reply.Document, []byte("null")))) {
					invalid = true
				}
				policies++
			case "/v2/heartbeat":
				if !mtls {
					invalid = true
				}
				beats++
			}
		}
		for k, values := range rec.Header() {
			for _, v := range values {
				w.Header().Add(k, v)
			}
		}
		if isReport && rec.Code != http.StatusOK {
			// Limit diagnostics to known error classes. No raw body, ID or message.
			var detail struct {
				Code string `json:"error"`
			}
			category := "other"
			if json.Unmarshal(rec.Body.Bytes(), &detail) == nil {
				switch detail.Code {
				case "ingest_busy", "storage_not_ready", "database_commit_uncertain", "device_identity_unavailable", "discovery_unavailable", "busy", "run_not_active", "revision_conflict":
					category = detail.Code
				}
			}
			t.Errorf("discovery receipt rejected status=%d class=%s", rec.Code, category)
		}
		if isReport && rec.Code == http.StatusOK {
			var ack struct {
				OK        bool `json:"ok"`
				Duplicate bool `json:"duplicate"`
			}
			if !mtls || page.RunID == nil || *page.RunID != runID || page.Sequence <= 0 ||
				json.Unmarshal(rec.Body.Bytes(), &ack) != nil || !ack.OK {
				invalid = true
				t.Error("unexpected discovery run or receipt")
				return
			}
			if page.Page == page.Pages-1 {
				// Check the durable receipt after the real handler has committed.
				// Neither the request body nor the identity is logged.
				var stamp time.Time
				err := admin.QueryRow(ctx, `SELECT s.updated_at FROM discovery_scans s JOIN discovery_runs d USING (organization_id,device_id)
                    WHERE s.organization_id=$1 AND s.device_id=$2 AND s.scope=$3 AND s.sequence=$4 AND s.pages=$5
                      AND d.id=$6 AND d.status='completed' AND s.finalized AND cardinality(s.received_pages)=s.pages
                      AND s.page_hashes->>($7::text)=$8`, org, device, page.Scope, page.Sequence, page.Pages, runID, fmt.Sprint(page.Page), fmt.Sprintf("%x", pageHash)).Scan(&stamp)
				if err != nil {
					invalid = true
					t.Error("missing durable final page")
					return
				}
				if !resumed && lostCount == 0 {
					if ack.Duplicate {
						invalid = true
					}
					lostHash, lostPage, lostSequence, scanStamp = pageHash, page.Page, page.Sequence, stamp
				} else if lostCount == 0 || !ack.Duplicate || lostHash != pageHash || lostSequence != page.Sequence || lostPage != page.Page || !scanStamp.Equal(stamp) {
					invalid = true
					t.Error("receipt replay did not preserve the page and its storage timestamp")
					return
				}
				if !resumed {
					lostCount++
					w.Header().Set("Content-Length", fmt.Sprint(rec.Body.Len()))
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("{"))
					return
				}
				recovered++
			} else if resumed || lostCount != 0 {
				invalid = true
				t.Error("unexpected delivery before the final page")
			}
		}
		if interrupt && path == candidate.Artifact && downloads == 1 && rec.Code == http.StatusOK {
			// Preserve the advertised length but close the response early. The
			// cut is downstream of all release, authorization and audit checks.
			full := rec.Body.Len()
			if full < 2 || w.Header().Get("Content-Length") != fmt.Sprint(full) {
				invalid = true
				t.Log("unexpected length before transport interruption")
				return
			}
			w.WriteHeader(rec.Code)
			n, e := w.Write(rec.Body.Bytes()[:full/2])
			if e != nil || n != full/2 {
				invalid = true
			}
			cuts++
			t.Logf("interrupted transfer sent=%d expected=%d", n, full)
			return
		}
		w.WriteHeader(rec.Code)
		w.Write(rec.Body.Bytes())
	})
	trace := traceSystemdTLS(t, f.a.config.channel)
	servers, listeners, err := f.a.AgentListeners(observe)
	if err != nil {
		t.Fatal(err)
	}
	for i, srv := range servers {
		if trace != nil {
			srv.ConnState = trace.observer([]string{"setup", "live"}[i])
		}
		go srv.Serve(listeners[i])
		defer srv.Close()
	}
	write("provision", map[string]any{"server_url": origin, "profile_id": profile, "bootstrap_token": string(deployment), "policy_public_key": f.a.policyKey(org).Public().(ed25519.PublicKey), "update_public_key": releaseKey, "edition": Edition, "platform": "linux", "version": os.Getenv("MILVAGO_TEST_AGENT_VERSION"), "expires_at": time.Now().UTC().Add(time.Hour).Format(time.RFC3339)})
	fmt.Println("SYSTEMD_READY")
	if manual {
		ui.start(t, f, admin, write, waitFor)
		ui.enroll(t, admin, org, write, waitFor)
		select {
		case selected := <-pending:
			ui.approve(t, admin, org, selected, profile, sealed, &mu, write, waitFor)
		case <-ctx.Done():
			t.Fatal("pending installation not observed")
		}
	}
	for _, phase := range phases {
		waitFor(phase)
		mu.Lock()
		// ExecStartPre presents the same organization profile on restart.
		// An accepted confirmation clears the pending request. A rejected
		// proof would leave it pending and cause the watch loop to retry.
		// Managed discovery imports the identity once. The service has
		// no ExecStartPre and must not request reinstallation on reboot.
		expected := 1
		if os.Getenv("MILVAGO_TEST_SYSTEMD_MODE") == "portable" {
			expected = 0
		}
		if resumed && confirmations != expected {
			t.Error("missing or repeated reinstallation confirmation")
		}
		if invalid || installs != 1 || activations != 1 || policies == 0 || beats == 0 {
			t.Errorf("%s boot invalid=%t installs=%d activations=%d policies=%d beats=%d", phase, invalid, installs, activations, policies, beats)
		}
		var count int
		if e := admin.QueryRow(ctx, `SELECT count(*) FROM devices d JOIN installer_installations i ON d.id=i.device_id AND d.organization_id=i.organization_id WHERE d.organization_id=$1 AND d.id=$2 AND d.status='approved' AND d.active_cert_sha384=$3 AND i.profile_id=$4 AND i.credential_ciphertext=''`, org, device, cert[:], profile).Scan(&count); e != nil || count != 1 {
			t.Error("wrong active certificate or retained enrollment bearer")
		}
		if campaign {
			var audits int
			var version string
			err := admin.QueryRow(ctx, `SELECT version, (SELECT count(*) FROM audit WHERE organization_id=$1 AND actor=$3 AND action='update.download' AND target=$4) FROM devices WHERE organization_id=$1 AND id=$2`, org, device, deviceAuditActorPrefix+device, candidate.Version).Scan(&version, &audits)
			t.Logf("campaign %s version=%s offers=%d downloads=%d audits=%d current=%d", phase, version, offers, downloads, audits, currentChecks)
			want, attempts := candidate.Version, 1
			if interrupt {
				if cuts != 1 {
					t.Error("missing delivery interruption")
				}
				if phase == "interrupted" {
					want = os.Getenv("MILVAGO_TEST_AGENT_VERSION")
				} else {
					attempts = 2
				}
			}
			retry = phase == "interrupted"
			if rollback {
				expectedOffers := 3
				if resumed {
					expectedOffers++
				}
				if err != nil || version != os.Getenv("MILVAGO_TEST_AGENT_VERSION") || audits != 1 || downloads != 1 || offers != expectedOffers || currentChecks != 0 {
					t.Errorf("wrong rollback result: %v", err)
				}
			} else if err != nil || version != want || audits != attempts || offers != 2*attempts || downloads != attempts || (retry && currentChecks != 0) || (!retry && currentChecks < 1) {
				t.Errorf("wrong campaign result: %v", err)
			}
			currentChecks = 0
		}
		if receipts {
			if delayed && resumed {
				if elapsed["/v1/discovery/policy"] < delay || elapsed["/v1/discovery/reports"] < delay {
					t.Error("missing delayed discovery response")
				} else {
					// The profile directory is removed at test exit. Leave only
					// these public timings alongside the isolated TLS trace.
					record, err := os.OpenFile("/tmp/systemd-delays.json", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
					if err != nil {
						t.Error(err)
					} else {
						if err := json.NewEncoder(record).Encode(elapsed); err != nil {
							t.Error(err)
						}
						if err := record.Close(); err != nil {
							t.Error(err)
						}
					}
				}
			}
			if lostCount < 1 || (!resumed && recovered != 0) || (resumed && recovered != 1) {
				t.Errorf("wrong receipt totals before=%d after=%d", lostCount, recovered)
			}
			fmt.Printf("SYSTEMD_RECEIPT_%s cuts=%d recovered=%d\n", phase, lostCount, recovered)
		}
		resumed = true
		policies, beats = 0, 0
		mu.Unlock()
		if t.Failed() {
			return
		}
		if retire && phase == "second" {
			// The driver signals this only after checking the RPM removal
			// markers and taking the final approved-device snapshot.
			waitFor("removed")
			mu.Lock()
			pin := agentchannel.Pin{Issuer: sha512.Sum384(issuer.Raw), Leaf: cert}
			retiredID := device
			mu.Unlock()
			retireSystemdDevice(t, f, admin, org, retiredID, profile, sealed, pin)
			write("retired", true)
			waitFor("retirement-checked")
		}
		fmt.Println("SYSTEMD_OK_" + phase)
	}
	if offline {
		// The driver signals only after the second VM exits cleanly.
		waitFor("offline")
		mu.Lock()
		pin := agentchannel.Pin{Issuer: sha512.Sum384(issuer.Raw), Leaf: cert}
		retiredID := device
		mu.Unlock()
		if console {
			retireInBrowser(t, f, admin, org, retiredID, profile, sealed, pin, write, waitFor, ui)
		} else {
			retireSystemdDevice(t, f, admin, org, retiredID, profile, sealed, pin)
		}
		mu.Lock()
		retired = true
		fmt.Println("SYSTEMD_REVOKED_OFFLINE")
		mu.Unlock()
		write("retired", true)
		waitFor("reconnected")
		mu.Lock()
		defer mu.Unlock()
		if invalid || device != retiredID || cert != pin.Leaf || installs != 1 || activations != 1 ||
			policies != 0 || beats != 0 || confirmations != 0 || recovered != 1 ||
			discoveryDenied == 0 || agentDenied == 0 {
			t.Fatal("reconnection did not demonstrate denial for the same retired device")
		}
		checkRetiredDeviceAccess(t, f, org, retiredID, pin, true)
		fmt.Printf("SYSTEMD_RETIREMENT_OK denied=%d discovery=%d agent=%d\n", denied, discoveryDenied, agentDenied)
	}
}
