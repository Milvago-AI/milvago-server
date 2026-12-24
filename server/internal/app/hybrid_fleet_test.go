package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Synthetic devices run in separate processes. No client state is shared,
// including the per-process key used to protect the test device identity.
type fleetProbe struct {
	org, installation, id, digest string
	cmd                           *exec.Cmd
	input                         io.WriteCloser
	output                        io.ReadCloser
	revision                      uint64
	proof                         json.RawMessage
	fingerprint                   string
}

func (p *fleetProbe) send(t *testing.T, command byte) {
	t.Helper()
	if _, err := p.input.Write([]byte{command}); err != nil {
		t.Fatal("fleet command", err)
	}
}
func (p *fleetProbe) receive(t *testing.T, target any) {
	t.Helper()
	if err := binary.Read(p.output, binary.BigEndian, target); err != nil {
		t.Fatal("missing fleet response", err)
	}
}

func startFleetProbe(t *testing.T, ctx context.Context, probe, org, installation string, fixture []any) *fleetProbe {
	t.Helper()
	cmd := exec.CommandContext(ctx, probe, "fleet")
	cmd.Env = []string{}
	for _, name := range []string{"TMPDIR", "TMP", "TEMP", "SystemRoot"} {
		if value := os.Getenv(name); value != "" {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		input.Close()
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
	raw, err := json.Marshal(fixture)
	if err != nil || len(raw) > 32768 {
		t.Fatal("invalid device fixture")
	}
	defer clear(raw)
	if err = binary.Write(input, binary.BigEndian, uint32(len(raw))); err != nil {
		t.Fatal(err)
	}
	if _, err = input.Write(raw); err != nil {
		t.Fatal(err)
	}
	return &fleetProbe{org: org, installation: installation, cmd: cmd, input: input, output: output}
}

type fleetSample struct {
	reply   policyReply
	known   string
	size    int
	code    int
	retries int
	pending bool
}
type fleetRecorder struct {
	handler    http.Handler
	mu         sync.Mutex
	replies    map[string]fleetSample
	substitute map[string]json.RawMessage
	fault      string
	attempts   int
}

func (m *fleetRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v5/policy" {
		m.handler.ServeHTTP(w, r)
		return
	}
	pin, ok := requestDeviceDigest(r)
	if !ok {
		w.WriteHeader(401)
		return
	}
	m.mu.Lock()
	fault := m.fault
	m.attempts++
	attempt := m.attempts
	m.mu.Unlock()
	rec := httptest.NewRecorder()
	switch {
	case fault == "disconnect":
		panic(http.ErrAbortHandler)
	case fault == "busy" || (fault == "once" && attempt == 1):
		reply(rec, 503, map[string]string{"error": "policy_pending", "message": "Signed policy unavailable."})
	case fault == "malformed":
		rec.WriteHeader(503)
		rec.Write([]byte(`{"error":"policy_pending","message":42}`))
	default:
		m.handler.ServeHTTP(rec, r)
	}
	var reply policyReply
	raw := rec.Body.Bytes()
	if rec.Code == 200 && json.Unmarshal(raw, &reply) != nil {
		w.WriteHeader(500)
		return
	}
	key := string(pin)
	m.mu.Lock()
	previous, duplicate := m.replies[key]
	if m.replies == nil {
		m.mu.Unlock()
		w.WriteHeader(500)
		return
	}
	known := r.Header.Get("X-Milvago-Policy-Digest")
	var failure struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	pending := rec.Code == http.StatusServiceUnavailable && json.Unmarshal(raw, &failure) == nil && failure.Error == "policy_pending"
	retries := 0
	if duplicate {
		if !previous.pending || previous.retries >= 5 || previous.known != known {
			m.mu.Unlock()
			w.WriteHeader(500)
			return
		}
		retries = previous.retries + 1
	}
	m.replies[key] = fleetSample{reply, known, len(raw), rec.Code, retries, pending}
	foreign := m.substitute[key]
	m.mu.Unlock()
	for _, value := range rec.Header().Values("Retry-After") {
		w.Header().Add("Retry-After", value)
	}
	// Replace only the proof, with a genuine signed proof from another
	// device. The client must retain its last verified cache on refusal.
	if foreign != nil && rec.Code == http.StatusOK {
		reply.Proof = foreign
		var err error
		raw, err = json.Marshal(reply)
		if err != nil {
			w.WriteHeader(500)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(rec.Code)
	w.Write(raw)
}

func (m *fleetRecorder) wave(t *testing.T, clients []*fleetProbe, swap int, changed int) []uint64 {
	t.Helper()
	cmd := byte('F')
	m.mu.Lock()
	m.replies = make(map[string]fleetSample)
	m.fault, m.attempts = "", 0
	m.substitute = make(map[string]json.RawMessage)
	if swap != 0 {
		cmd = 'X'
		for i, p := range clients {
			m.substitute[p.digest] = clients[i^swap].proof
		}
	}
	m.mu.Unlock()
	start := time.Now()
	for _, p := range clients {
		p.send(t, cmd)
	}
	samples := make([]uint64, len(clients))
	for i, p := range clients {
		var result [2]uint64
		p.receive(t, &result)
		revision := result[0]
		samples[i] = result[1]
		m.mu.Lock()
		sample, found := m.replies[p.digest]
		m.mu.Unlock()
		if !found || sample.code != 200 || sample.known != p.fingerprint || int64(revision) != sample.reply.Revision || len(sample.reply.Proof) == 0 {
			t.Fatalf("device %d invalid publication: found=%t status=%d", i, found, sample.code)
		}
		full := p.revision == 0 || changed == i
		if full {
			if revision <= p.revision || len(sample.reply.Document) <= 4 {
				t.Fatalf("device %d missing new document", i)
			}
			sum := sha512.Sum384(sample.reply.Document)
			next := hex.EncodeToString(sum[:])
			if p.fingerprint == next {
				t.Fatal("unchanged digest after policy revision")
			}
			p.fingerprint = next
			p.revision = revision
			t.Logf("device %d full reply %d bytes, %d ms", i, sample.size, samples[i]/1000)
		} else if revision != p.revision || string(sample.reply.Document) != "null" {
			t.Fatalf("device %d unexpected cache miss", i)
		}
		if swap == 0 {
			p.proof = sample.reply.Proof
		} else if bytes.Equal(clients[i^swap].proof, sample.reply.Proof) {
			t.Fatal("identical proofs for different devices")
		}
	}
	if changed != -1 {
		t.Logf("publication wave completed in %v", time.Since(start))
	}
	return samples
}

func TestHybridFleet(t *testing.T) {
	probe := os.Getenv("MILVAGO_TLS_PROBE")
	if os.Getenv("MILVAGO_TLS_FLEET") != "1" || !filepath.IsAbs(probe) {
		t.Skip("requires disposable PostgreSQL and an absolute debug probe path")
	}
	f := newSecurityFixture(t)
	f.p.email = "admin@example.test"
	f.p.subject = "test-owner"
	f.loginOwner(t)
	ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
	defer cancel()
	restart := os.Getenv("MILVAGO_TEST_DATABASE_RESTART") == "1"
	size := 4
	switch os.Getenv("MILVAGO_TLS_FLEET_SIZE") {
	case "", "4":
	case "8":
		size = 8
	case "16":
		size = 16
	case "32":
		size = 32
	case "48":
		size = 48
	case "64", "80", "96":
		// Larger synthetic fleets have their own isolated runner and never
		// share the database restart scenario or a production license.
		if restart || os.Getenv("MILVAGO_TEST_OVERLOAD") != "1" {
			t.Fatal("large fleets require the isolated overload run")
		}
		size = 64
		switch os.Getenv("MILVAGO_TLS_FLEET_SIZE") {
		case "80":
			size = 80
		case "96":
			size = 96
		}
	default:
		t.Fatal("expected 4, 8, 16, 32, 48, or an isolated fleet of 64, 80 or 96")
	}
	dictionary := os.Getenv("MILVAGO_TEST_FLEET_DICTIONARY") == "1"
	if dictionary {
		if size != 64 && size != 80 {
			t.Fatal("the mixed dictionary wave requires an isolated 64- or 80-device fleet")
		}
		configureFleetDictionary(t, f)
	}
	t.Logf("signing capacity: %d workers, %d waiting, %d bytes", cap(policySigners.workers), policySigners.maxWaiting, signingQueueBudget)
	orgs := []string{f.session.Organization.ID}
	perOrg := min(4, size/2)
	if restart && Edition == "community" {
		// OpenRuntimeDatabase enforces the single-organization invariant.
		perOrg = size
	} else {
		orgs = append(orgs, f.testTenantOtherFixture(t))
		for len(orgs) < size/perOrg {
			var extra string
			err := f.admin.QueryRow(ctx, "INSERT INTO organizations(name,parent_id) VALUES('Fleet ' || gen_random_uuid()::text,$1) RETURNING id", orgs[0]).Scan(&extra)
			if err != nil {
				t.Fatal(err)
			}
			orgs = append(orgs, extra)
		}
	}
	if err := f.a.ensureDeploymentKeys(ctx); err != nil {
		t.Fatal(err)
	}
	root, key, _ := testHybridCert(t, nil, nil, "test-root")
	server, _, priv := testHybridCert(t, root, key, "test-server")
	spec := channelSettings{root.Raw, "https://127.0.0.1:1", "https://127.0.0.1:2", "127.0.0.1:1", "127.0.0.1:2", server.Raw, priv, nil}
	for _, org := range orgs {
		ca, _, secret := testHybridCert(t, nil, nil, "test-"+org)
		seed := make([]byte, 32)
		rand.Read(seed)
		spec.Tenants = append(spec.Tenants, tenantMaterial{ID: org, Keyset: "fleet1", Seed: seed, Certificate: ca.Raw, Key: secret})
	}
	f.a.config.SigningKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{25}, 32))
	if err := configureChannel(&f.a.config, spec, bytes.Repeat([]byte{92}, 32)); err != nil {
		t.Fatal(err)
	}
	ch := f.a.config.channel
	ch.enrollment, ch.operational = "127.0.0.1:0", "127.0.0.1:0"
	f.a.registerChannelRoutes()
	recorder := &fleetRecorder{handler: f.a.Handler()}
	servers, listeners, err := f.a.AgentListeners(recorder)
	if err != nil {
		t.Fatal(err)
	}
	ch.enrollmentURL = "https://" + listeners[0].Addr().String()
	ch.operationalURL = "https://" + listeners[1].Addr().String()
	for i, srv := range servers {
		go srv.Serve(listeners[i])
		defer srv.Close()
	}
	pins := map[string]any{"origin": "https://legacy.invalid", "enrollment": ch.enrollmentURL, "operational": ch.operationalURL, "anchor": root.Raw}
	var tunnels atomic.Int32
	proxy := newHybridTestProxy(listeners, &tunnels)
	defer proxy.Close()
	selectOrg := func(org string) {
		if _, err := f.admin.Exec(ctx, "SELECT set_config('milvago.organization_id',$1,false)", org); err != nil {
			t.Fatal(err)
		}
	}
	deployments := map[string][]byte{}
	checkKeys := func() {
		for _, org := range orgs {
			selectOrg(org)
			var count int
			var sealed string
			err := f.admin.QueryRow(ctx, `SELECT count(*),coalesce(max(secret_ciphertext),'') FROM installer_profiles WHERE organization_id=$1 AND platform IS NULL AND NOT revoked`, org).Scan(&count, &sealed)
			if err != nil || count != 1 {
				t.Fatal("expected one deployment credential per tenant", err)
			}
			value, err := f.a.openShadow(org, "deployment-key:"+org, sealed)
			if err != nil || len(value) != 43 {
				t.Fatal("missing deployment key", err)
			}
			if old := deployments[org]; old != nil && !bytes.Equal(old, value) {
				t.Fatal("deployment credential changed")
			}
			deployments[org] = value
		}
		for i, org := range orgs {
			for _, other := range orgs[:i] {
				if bytes.Equal(deployments[org], deployments[other]) {
					t.Fatal("shared deployment credential")
				}
			}
		}
	}
	checkKeys()
	var clients []*fleetProbe
	approved := 0
	approvePending := func() {
		for _, p := range clients[approved:] {
			var id [36]byte
			p.receive(t, &id)
			p.id = string(id[:])
			if !uuidPattern.MatchString(p.id) {
				t.Fatal("invalid fleet identity")
			}
			selectOrg(p.org)
			// Simulate the independent administrator decision after checking the
			// actual installation row. The console flow is covered in TestHybridNetwork.
			result, err := f.admin.Exec(ctx, `UPDATE devices d SET status='approved' FROM installer_installations i WHERE d.organization_id=$1 AND d.id=$2 AND i.organization_id=d.organization_id AND i.device_id=d.id AND i.installation_id=$3 AND d.status IN ('pending','approved')`, p.org, p.id, p.installation)
			if err != nil || result.RowsAffected() != 1 {
				t.Fatal("unbound fleet installation", err)
			}
			p.send(t, 1)
		}
		approved = len(clients)
	}
	limit := deviceBudget["/v2/install"]
	if limit <= 0 {
		t.Fatal("missing installation budget")
	}
	for _, org := range orgs {
		for index := range perOrg {
			// Deployment keys have an independent per-minute installation
			// budget. Wait only during registration, never during signing.
			if index > 0 && index%limit == 0 {
				approvePending()
				next := time.Now().Truncate(time.Minute).Add(time.Minute + time.Second)
				t.Logf("installation budget reached after %d devices; resuming in the next minute", index)
				select {
				case <-ctx.Done():
					t.Fatal("installation deadline")
				case <-time.After(time.Until(next)):
				}
			}
			var route any
			if index%2 == 1 {
				route = proxy.URL
			}
			var installation string
			if err := f.admin.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&installation); err != nil {
				t.Fatal(err)
			}
			public := f.a.policyKey(org).Public().(ed25519.PublicKey)
			clients = append(clients, startFleetProbe(t, ctx, probe, org, installation, []any{pins, org, public, installation, randomToken(), string(deployments[org]), route}))
		}
	}
	approvePending()
	unique := map[string]bool{}
	for _, p := range clients {
		var ready byte
		p.receive(t, &ready)
		selectOrg(p.org)
		var digest []byte
		err := f.admin.QueryRow(ctx, `SELECT d.credential_hash FROM devices d JOIN installer_installations i ON d.id=i.device_id AND d.organization_id=i.organization_id WHERE d.organization_id=$1 AND d.id=$2 AND d.active_cert_sha384 IS NOT NULL AND i.credential_ciphertext=''`, p.org, p.id).Scan(&digest)
		if err != nil || ready != 'R' || len(digest) != 32 || unique[string(digest)] {
			t.Fatal("device activation failed", err)
		}
		p.digest = string(digest)
		unique[p.digest] = true
	}
	// Release all devices at once. The probes must recover from real
	// signing admission failures through the normal agent refresh path.
	before := policySigners.refused.Load()
	cold := recorder.wave(t, clients, 0, -2)
	if dictionary {
		verifyFleetDictionary(t, recorder, clients, orgs[0])
	}
	refused := policySigners.refused.Load() - before
	recorder.mu.Lock()
	retries, recovered, maxRetries := 0, 0, 0
	for _, sample := range recorder.replies {
		retries += sample.retries
		if sample.retries > 0 {
			recovered++
		}
		maxRetries = max(maxRetries, sample.retries)
	}
	recorder.mu.Unlock()
	if waiting, charge := policySigners.backlog(); uint64(retries) != refused || waiting != 0 || charge != 0 || len(policySigners.workers) != 0 {
		t.Fatalf("unexpected cold retry accounting: %d retries for %d refusals", retries, refused)
	}
	slices.Sort(cold)
	t.Logf("cold burst: %d devices in %d organizations, %d recovered after %d refusals, max retries=%d, p95=%dms max=%dms", len(clients), len(orgs), recovered, refused, maxRetries, cold[(len(cold)*95+99)/100-1]/1000, cold[len(cold)-1]/1000)
	var times []uint64
	start := time.Now()
	for range 8 {
		times = append(times, recorder.wave(t, clients, 0, -1)...)
	}
	slices.Sort(times)
	elapsed := time.Since(start)
	recorder.mu.Lock()
	smallest, largest := recorder.replies[clients[0].digest].size, 0
	for _, sample := range recorder.replies {
		smallest = min(smallest, sample.size)
		largest = max(largest, sample.size)
	}
	recorder.mu.Unlock()
	t.Logf("%d authenticated refreshes, %d devices, p50=%dms p95=%dms max=%dms wall=%v, last wave %d-%d bytes per proof reply", len(times), len(clients), times[len(times)/2-1]/1000, times[(len(times)*95+99)/100-1]/1000, times[len(times)-1]/1000, elapsed, smallest, largest)
	// XOR the route bit, the organization bit, then both.
	other := perOrg
	if len(orgs) == 1 {
		other = 2
	}
	for _, swap := range []int{1, other, other + 1} {
		recorder.wave(t, clients, swap, -1)
	}
	selectOrg(clients[0].org)
	if tag, err := f.admin.Exec(ctx, `UPDATE devices SET capabilities='["browser.navigation","browser-extension"]' WHERE id=$1 AND organization_id=$2`, clients[0].id, clients[0].org); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("revision change", err)
	}
	recorder.wave(t, clients, 0, 0)
	recorder.wave(t, clients, 0, -1)
	for _, p := range clients {
		selectOrg(p.org)
		var valid bool
		err := f.admin.QueryRow(ctx, `SELECT signed_revision=revision AND revision=$3 AND octet_length(signed_pair)=29856 AND signed_keyset='fleet1' FROM dlp_device_policy_versions WHERE organization_id=$1 AND device_id=$2`, p.org, p.id, p.revision).Scan(&valid)
		if err != nil || !valid {
			t.Fatal("unexpected persisted policy index", err)
		}
	}
	expectedProofs := uint64(14*len(clients) - 1)
	if restart {
		checkFleetRestart(t, f, recorder, clients)
		expectedProofs += uint64(len(clients))
	}
	checkFleetInterruptions(t, f, recorder, clients[1])
	selectOrg(clients[0].org)
	checkQueuedRevocation(t, f, recorder, clients[0])
	recorder.wave(t, clients[1:], 0, -1)
	if restart {
		checkAPIProcessRestart(t, f, spec, servers, listeners, clients[1:])
	}
	for _, p := range clients {
		p.send(t, 'Q')
		p.input.Close()
		if err := p.cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	checkKeys()
	// One extra configuration for the changed device and one fewer
	// client after revocation in the last of the 14 proof waves.
	// The isolated recovery check requests one additional proof.
	n := uint64(len(clients))
	if tunnels.Load() < int32(n) || f.a.crypto.certActivated.Load() != n || f.a.crypto.configSent.Load() != n+1 || f.a.crypto.proofOnly.Load() != expectedProofs {
		t.Fatal("inconsistent channel metrics")
	}
}

// Use the negative probe to require offline status, byte-identical verified
// cache and the same revision. Each request traverses the actual TLS tunnel.
func checkFleetInterruptions(t *testing.T, f *securityFixture, m *fleetRecorder, p *fleetProbe) {
	t.Helper()
	for _, fault := range []string{"disconnect", "malformed", "busy", "database"} {
		func() {
			if fault == "database" {
				// Withhold all connections in this disposable application pool.
				// Force a fresh authorization query instead of a routing cache hit.
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				f.a.deviceRouting.forget([]byte(p.digest))
				for range f.a.db.Stat().MaxConns() {
					conn, err := f.a.db.Acquire(ctx)
					if err != nil {
						t.Fatal("cannot saturate fixture pool", err)
					}
					defer conn.Release()
				}
			}
			m.mu.Lock()
			m.replies = make(map[string]fleetSample)
			m.fault, m.attempts = fault, 0
			m.mu.Unlock()
			p.send(t, 'X')
			var result [2]uint64
			p.receive(t, &result)
			m.mu.Lock()
			attempts, sample := m.attempts, m.replies[p.digest]
			m.mu.Unlock()
			if result[0] != p.revision || result[1] > 9000000 {
				t.Fatal("cache revision or request deadline", fault)
			}
			if fault == "busy" {
				if attempts < 2 || attempts > 6 || !sample.pending || sample.retries != attempts-1 {
					t.Fatalf("unbounded or missing retries, attempts=%d", attempts)
				}
			} else if attempts != 1 || (fault != "disconnect" && (sample.code != 503 || sample.pending)) {
				t.Fatalf("unexpected %s response: attempts=%d status=%d", fault, attempts, sample.code)
			}
			t.Logf("%s: verified cache retained offline, %d attempt(s), %d ms", fault, attempts, result[1]/1000)
		}()
	}
	m.wave(t, []*fleetProbe{p}, 0, -1)
}

// Hold the workers only in this test. Revoke through the real console
// route while the request is queued between its two authorization checks.
func checkQueuedRevocation(t *testing.T, f *securityFixture, m *fleetRecorder, p *fleetProbe) {
	t.Helper()
	if tag, err := f.admin.Exec(t.Context(), `UPDATE devices SET capabilities='["browser.navigation"]' WHERE id=$1 AND organization_id=$2`, p.id, p.org); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("revocation revision change", err)
	}
	m.mu.Lock()
	m.replies = make(map[string]fleetSample)
	m.fault, m.attempts = "once", 0
	m.mu.Unlock()
	func() {
		for range cap(policySigners.workers) {
			if err := policySigners.acquire(t.Context()); err != nil {
				t.Fatal(err)
			}
			defer policySigners.release()
		}
		p.send(t, 'R')
		waitSigningQueue(t, policySigners)
		requireHTTP(t, f.call("POST", "/api/devices/"+p.id+"/revoke", nil, f.sessionCookie, f.session.CSRF, f.config.AppURL, ""), 200)
		if waiting, _ := policySigners.backlog(); waiting == 0 {
			t.Fatal("revocation blocked behind the signing queue")
		}
	}()
	var result byte
	p.receive(t, &result)
	m.mu.Lock()
	status, attempts := m.replies[p.digest].code, m.attempts
	m.mu.Unlock()
	if result != 'D' || status != 401 || attempts != 2 {
		t.Fatalf("expected cache invalidation and 401 after revocation, got %d", status)
	}
	t.Log("revocation during signing wait denied publication and cleared the agent cache")
}

// Use the same configuration API as an administrator. The other organizations
// keep their original policies, so the first wave mixes different sizes.
func configureFleetDictionary(t *testing.T, f *securityFixture) {
	t.Helper()
	const path = "/api/dlp/settings"
	w := f.call("GET", path, nil, f.sessionCookie, "", "", "")
	requireHTTP(t, w, http.StatusOK)
	var settings DLPSettings
	if err := json.Unmarshal(w.Body.Bytes(), &settings); err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		id := fmt.Sprintf("fleet-terms-%d", i)
		values := make([]string, 180)
		for j := range values {
			values[j] = fmt.Sprintf("synthetic-project-%d-division-%03d-restricted-reference-%032d", i, j, j)
		}
		settings.Policy.Detectors = append(settings.Policy.Detectors, DLPDetector{
			ID: id, Name: id, Definition: dlpJSON(map[string]any{"kind": "dictionary", "values": values, "exceptions": []string{}}),
		})
		var parsed struct {
			Rule DLPRule `json:"rule"`
		}
		source := fmt.Sprintf(`WHEN prompt MATCHES detector("%s") SCOPE channel = "browser" THEN BLOCK`, id)
		if err := dlpEngine(t.Context(), map[string]any{"op": "parse", "source": source}, &parsed); err != nil {
			t.Fatal(err)
		}
		parsed.Rule.ID, parsed.Rule.Name, parsed.Rule.Mode = id, id, "active"
		settings.Policy.Rules = append(settings.Policy.Rules, parsed.Rule)
	}
	settings.Policy.Inspection = true
	body := map[string]any{"revision": settings.Revision, "policy": settings.Policy}
	w = f.call("PUT", path, body, f.sessionCookie, f.session.CSRF, f.a.config.AppURL, "")
	requireHTTP(t, w, http.StatusOK)
}

// Inspect the exact full documents that the Rust agents accepted. Comparing
// wire length alone would miss a truncated dictionary or a cross-tenant mixup.
func verifyFleetDictionary(t *testing.T, m *fleetRecorder, clients []*fleetProbe, org string) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	var large, largest, baseline int
	for _, p := range clients {
		sample := m.replies[p.digest]
		var envelope [][]byte
		var fields []string
		if json.Unmarshal(sample.reply.Document, &envelope) != nil || len(envelope) != 3 ||
			json.Unmarshal(envelope[0], &fields) != nil || len(fields) != 8 || fields[3] != p.org {
			t.Fatal("invalid signed fleet document")
		}
		raw, err := base64.StdEncoding.DecodeString(fields[7])
		if err != nil {
			t.Fatal(err)
		}
		if p.org != org {
			if bytes.Contains(raw, []byte("fleet-terms-")) || bytes.Contains(raw, []byte("synthetic-project-")) {
				t.Fatal("unexpected dictionary in another organization's policy")
			}
			baseline = max(baseline, len(raw))
			continue
		}
		if len(raw) < 60<<10 || bytes.Count(raw, []byte("synthetic-project-")) != 720 {
			t.Fatal("incomplete dictionary policy", len(raw))
		}
		large++
		largest = max(largest, len(raw))
	}
	if large != 4 || baseline == 0 || largest < baseline+(56<<10) {
		t.Fatal("expected four large policies and a smaller control group", large, largest, baseline)
	}
	t.Logf("dictionary wave: %d devices with 720 terms each, %d bytes max, %d controls up to %d bytes", large, largest, len(clients)-large, baseline)
}
