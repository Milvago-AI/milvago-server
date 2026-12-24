package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"milvago/server/internal/agentchannel"
)

// Keep the same Rust process, installation, organization, policy keys and
// server trust root while the two listeners restart with fresh issuer data.
func TestDeviceIssuerRotation(t *testing.T) {
	runIssuerRotation(t, false)
}

func TestServerRootRotation(t *testing.T) {
	runIssuerRotation(t, true)
}

func runIssuerRotation(t *testing.T, rotateRoot bool) {
	probe := os.Getenv("MILVAGO_TLS_PROBE")
	if !filepath.IsAbs(probe) {
		t.Skip("requires fleet probe and disposable PostgreSQL")
	}
	f := newSecurityFixture(t)
	f.p.email = "admin@example.test"
	f.p.subject = "test-owner"
	f.loginOwner(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	org := f.session.Organization.ID
	f.a.config.SigningKey = rotationSigningKey()
	if err := f.a.ensureDeploymentKeys(ctx); err != nil {
		t.Fatal(err)
	}
	deployment := func() []byte {
		key := rotationCredential(t, ctx, f)
		t.Cleanup(func() { clear(key) })
		return key
	}
	initial := deployment()

	root, rootKey, _ := testHybridCert(t, nil, nil, "root")
	server, _, priv := testHybridCert(t, root, rootKey, "server")
	// Identical CA subjects exercise disambiguation by actual signature.
	old, _, oldKey := testHybridCert(t, nil, nil, "organization")
	next, _, newKey := testHybridCert(t, nil, nil, "organization")
	tenant := tenantMaterial{ID: org, Keyset: "test1", Seed: bytes.Repeat([]byte{44}, 32), Certificate: old.Raw, Key: oldKey}
	spec := channelSettings{root.Raw, "https://127.0.0.1:1", "https://127.0.0.1:2", "127.0.0.1:1", "127.0.0.1:2", server.Raw, priv, []tenantMaterial{tenant}}
	var stop func()
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	var tunnels atomic.Int32
	var proxy string
	var observed atomic.Pointer[agentchannel.Pin]
	start := func(first bool) {
		t.Helper()
		if stop != nil {
			stop()
			stop = nil
		}
		cfg := Config{Role: RoleAPI, SigningKey: f.a.config.SigningKey}
		if err := configureChannel(&cfg, spec, bytes.Repeat([]byte{92}, 32)); err != nil {
			t.Fatal(err)
		}
		ch := cfg.channel
		f.a.config.channel = ch
		f.a.config.signedPolicies = cfg.signedPolicies
		if first {
			ch.enrollment, ch.operational = "127.0.0.1:0", "127.0.0.1:0"
			f.a.registerChannelRoutes()
		}
		handler := f.a.Handler()
		servers, listeners, err := f.a.AgentListeners(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v5/policy" {
				if pin, ok := r.Context().Value(verifiedDevicePin{}).(agentchannel.Pin); ok {
					observed.Store(&pin)
				}
			}
			handler.ServeHTTP(w, r)
		}))
		if err != nil {
			t.Fatal(err)
		}
		if first {
			spec.Enrollment, spec.Operational = listeners[0].Addr().String(), listeners[1].Addr().String()
			spec.EnrollmentURL, spec.OperationalURL = "https://"+spec.Enrollment, "https://"+spec.Operational
			ch.enrollmentURL, ch.operationalURL = spec.EnrollmentURL, spec.OperationalURL
			tunnel := newHybridTestProxy([]net.Listener{listeners[0], listeners[1]}, &tunnels)
			t.Cleanup(tunnel.Close)
			proxy = tunnel.URL
		}
		done := make(chan error, len(servers))
		for i, srv := range servers {
			go func() { done <- srv.Serve(listeners[i]) }()
		}
		stop = func() {
			for _, srv := range servers {
				if err := srv.Shutdown(ctx); err != nil {
					srv.Close()
					t.Error(err)
				}
			}
			for range servers {
				if err := <-done; err != http.ErrServerClosed {
					t.Error(err)
				}
			}
		}
	}
	start(true)
	pins := map[string]any{"origin": "https://legacy.invalid", "enrollment": spec.EnrollmentURL, "operational": spec.OperationalURL, "anchor": root.Raw}
	clients := rotationClients(t, ctx, f, probe, pins, initial, proxy)
	check := func(p *fleetProbe, command byte, issuer [48]byte) agentchannel.Pin {
		t.Helper()
		observed.Store(nil)
		p.send(t, command)
		var response [2]uint64
		p.receive(t, &response)
		pin := observed.Load()
		if pin == nil || pin.Issuer != issuer || response[0] == 0 {
			t.Fatal("wrong policy channel")
		}
		requireRotationBinding(t, ctx, f, p, *pin)
		return *pin
	}
	before, after := sha512.Sum384(old.Raw), sha512.Sum384(next.Raw)
	first := check(clients[0], 'F', before)
	second := check(clients[1], 'F', before)
	if first.Leaf == second.Leaf {
		t.Fatal("shared device certificate")
	}
	if rotateRoot {
		successor, successorKey, _ := testHybridCert(t, nil, nil, "root")
		newLeaf, _, newPrivate := testHybridCert(t, successor, successorKey, "server")
		firstRoot, secondRoot := fmt.Sprintf("%x", sha512.Sum384(root.Raw)), fmt.Sprintf("%x", sha512.Sum384(successor.Raw))

		// A prepared agent cannot switch before the actual TLS endpoint.
		clients[0].changeRoot(t, firstRoot, secondRoot, successor.Raw, false)
		if check(clients[0], 'F', before) != first {
			t.Fatal("premature root switch")
		}
		spec.Root, spec.Certificate, spec.Key = successor.Raw, newLeaf.Raw, newPrivate
		// A fresh, correctly signed profile with a different policy seed must fail.
		spec.Tenants[0].Seed = bytes.Repeat([]byte{49}, 32)
		start(false)
		time.Sleep(time.Second)
		clients[0].changeRoot(t, firstRoot, secondRoot, successor.Raw, false)
		spec.Tenants[0].Seed = tenant.Seed
		start(false)
		for i, p := range clients {
			p.changeRoot(t, firstRoot, firstRoot, successor.Raw, false)
			p.changeRoot(t, secondRoot, secondRoot, successor.Raw, false)
			p.changeRoot(t, firstRoot, secondRoot, []byte{0x89, 'P', 'N', 'G'}, false)
			p.changeRoot(t, firstRoot, secondRoot, successor.Raw, true)
			if check(p, 'F', before) != []agentchannel.Pin{first, second}[i] {
				t.Fatal("changed device during root rotation")
			}
		}
		// Prove refusal even when the previous server and its real key return.
		spec.Root, spec.Certificate, spec.Key = root.Raw, server.Raw, priv
		start(false)
		time.Sleep(time.Second)
		clients[0].changeRoot(t, secondRoot, firstRoot, root.Raw, false)
		spec.Root, spec.Certificate, spec.Key = successor.Raw, newLeaf.Raw, newPrivate
		start(false)
		if check(clients[0], 'F', before) != first || check(clients[1], 'F', before) != second || !bytes.Equal(initial, deployment()) || tunnels.Load() == 0 {
			t.Fatal("wrong identities after root rollback")
		}
		t.Log("root rotation: direct and CONNECT, two unchanged certificates, rollback and mixed profile denied")
	} else {
		tenant.Certificate, tenant.Key = next.Raw, newKey
		tenant.Previous = &previousIssuer{Certificate: old.Raw, RetireAt: time.Now().UTC().Add(24 * time.Hour)}
		spec.Tenants[0] = tenant
		start(false)
		if check(clients[0], 'F', before) != first || check(clients[1], 'F', before) != second {
			t.Fatal("restart changed identities")
		}
		renewed := check(clients[0], 'N', after)
		if renewed.Leaf == first.Leaf || check(clients[1], 'F', before) != second {
			t.Fatal("peer changed during renewal")
		}
		renewedPeer := check(clients[1], 'N', after)
		if renewedPeer.Leaf == second.Leaf || renewedPeer.Leaf == renewed.Leaf {
			t.Fatal("invalid renewed certificate")
		}
		tenant.Previous = nil
		spec.Tenants[0] = tenant
		start(false)
		if check(clients[0], 'F', after) != renewed || check(clients[1], 'F', after) != renewedPeer || !bytes.Equal(initial, deployment()) || tunnels.Load() == 0 {
			t.Fatal("final issuer or deployment mismatch")
		}
		t.Log("issuer rollover: direct and CONNECT, two distinct certificates renewed, one unchanged deployment credential")
	}
	stopRotationClients(t, clients)
}

func rotationCredential(t *testing.T, ctx context.Context, f *securityFixture) []byte {
	org := f.session.Organization.ID
	t.Helper()
	var count int
	var sealed string
	err := f.admin.QueryRow(ctx, `SELECT count(*),coalesce(max(secret_ciphertext),'') FROM installer_profiles WHERE organization_id=$1 AND platform IS NULL AND NOT revoked`, org).Scan(&count, &sealed)
	if err != nil || count != 1 {
		t.Fatal("expected one deployment credential", err)
	}
	key, err := f.a.openShadow(org, "deployment-key:"+org, sealed)
	if err != nil || len(key) != 43 {
		t.Fatal("missing deployment key")
	}
	return key
}

func rotationClients(t *testing.T, ctx context.Context, f *securityFixture, probe string, pins map[string]any, initial []byte, proxy string) []*fleetProbe {
	t.Helper()
	org := f.session.Organization.ID
	public := f.a.policyKey(org).Public().(ed25519.PublicKey)
	var clients []*fleetProbe
	for _, route := range []any{nil, proxy} {
		var installation string
		if err := f.admin.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&installation); err != nil {
			t.Fatal(err)
		}
		p := startFleetProbe(t, ctx, probe, org, installation, []any{pins, org, public, installation, randomToken(), string(initial), route})
		var id [36]byte
		p.receive(t, &id)
		p.id = string(id[:])
		result, err := f.admin.Exec(ctx, `UPDATE devices d SET status='approved' FROM installer_installations i WHERE d.organization_id=$1 AND d.id=$2 AND i.organization_id=d.organization_id AND i.device_id=d.id AND i.installation_id=$3 AND d.status IN ('pending','approved')`, org, p.id, p.installation)
		if err != nil || result.RowsAffected() != 1 {
			t.Fatal("unbound installation", err)
		}
		p.send(t, 1)
		var ready byte
		p.receive(t, &ready)
		if ready != 'R' {
			t.Fatal("activation missing")
		}
		clients = append(clients, p)
	}
	return clients
}

func (p *fleetProbe) changeRoot(t *testing.T, oldHash, newHash string, der []byte, succeed bool) {
	t.Helper()
	data, err := json.Marshal([]any{oldHash, newHash, succeed})
	if err != nil {
		t.Fatal(err)
	}
	p.send(t, 'T')
	for _, raw := range [][]byte{data, der} {
		if err = binary.Write(p.input, binary.BigEndian, uint32(len(raw))); err != nil {
			t.Fatal(err)
		}
		if _, err = p.input.Write(raw); err != nil {
			t.Fatal(err)
		}
	}
	var ack byte
	p.receive(t, &ack)
	if ack != 'T' {
		t.Fatal("root change result")
	}
}

func requireRotationBinding(t *testing.T, ctx context.Context, f *securityFixture, p *fleetProbe, pin agentchannel.Pin) {
	t.Helper()
	org := f.session.Organization.ID
	var digest, leaf []byte
	err := f.admin.QueryRow(ctx, `SELECT credential_hash,active_cert_sha384 FROM devices WHERE organization_id=$1 AND id=$2 AND status='approved' AND pending_cert_hash IS NULL`, org, p.id).Scan(&digest, &leaf)
	if err != nil || !bytes.Equal(leaf, pin.Leaf[:]) || !bytes.Equal(digest, devicePinDigest(pin)) {
		t.Fatal("wrong durable certificate binding", err)
	}
}

func stopRotationClients(t *testing.T, clients []*fleetProbe) {
	t.Helper()
	for _, p := range clients {
		p.send(t, 'Q')
		p.input.Close()
		if err := p.cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	}
}
