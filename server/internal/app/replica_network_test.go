package app

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"milvago/server/internal/agentchannel"
)

// Model a rolling deployment. At a mixed root, only the matching side
// should be reachable. After convergence, a different process must be
// able to finish enrollment and immediately enforce revocation.
func TestHybridReplicaRotation(t *testing.T) {
	probe := os.Getenv("MILVAGO_TLS_PROBE")
	if !filepath.IsAbs(probe) {
		t.Skip("requires fleet probe and disposable PostgreSQL")
	}
	if !replicaDatabase(os.Getenv("TEST_DATABASE_URL"), "milvago_runtime") || !replicaDatabase(os.Getenv("TEST_MIGRATION_DATABASE_URL"), "milvago_migration") {
		t.Skip("requires isolated loopback PostgreSQL and separate test roles")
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
	initial := rotationCredential(t, ctx, f)
	defer clear(initial)
	root, rootKey, _ := testHybridCert(t, nil, nil, "root")
	successor, successorKey, _ := testHybridCert(t, nil, nil, "root")
	old, _, oldKey := testHybridCert(t, nil, nil, "organization")
	next, _, newKey := testHybridCert(t, nil, nil, "organization")
	before, after := sha512.Sum384(old.Raw), sha512.Sum384(next.Raw)
	firstRoot, secondRoot := fmt.Sprintf("%x", sha512.Sum384(root.Raw)), fmt.Sprintf("%x", sha512.Sum384(successor.Raw))
	front := newReplicaFront(t)
	var tunnels atomic.Int32
	proxy := newHybridTestProxy(front.listeners, &tunnels)
	t.Cleanup(proxy.Close)
	enrollment, operational := front.listeners[0].Addr().String(), front.listeners[1].Addr().String()
	tenant := tenantMaterial{ID: org, Keyset: "test1", Seed: bytes.Repeat([]byte{44}, 32), Certificate: old.Raw, Key: oldKey}
	start := func(ca *x509.Certificate, key *mldsa.PrivateKey) *testReplica {
		t.Helper()
		server, _, priv := testHybridCert(t, ca, key, "server")
		return startTestReplica(t, ctx, f, channelSettings{ca.Raw, "https://" + enrollment, "https://" + operational, enrollment, operational, server.Raw, priv, []tenantMaterial{tenant}})
	}
	a := start(root, rootKey)
	front.target.Store(a)
	pins := map[string]any{"origin": "https://legacy.invalid", "enrollment": "https://" + enrollment, "operational": "https://" + operational, "anchor": root.Raw}
	clients := rotationClients(t, ctx, f, probe, pins, initial, proxy.URL)
	policy := func(node *testReplica, p *fleetProbe, cmd byte, issuer [48]byte) agentchannel.Pin {
		t.Helper()
		front.target.Store(node)
		prev := node.stats(t)
		count := front.forwarded.Load()
		proxied := tunnels.Load()
		p.send(t, cmd)
		var reply [2]uint64
		p.receive(t, &reply)
		current := node.stats(t)
		if reply[0] == 0 || front.forwarded.Load() == count || (tunnels.Load() > proxied) != (p == clients[1]) {
			t.Fatal("unexpected policy route")
		}
		if cmd == 'X' {
			if current.Requests != prev.Requests {
				t.Fatal("untrusted root reached HTTP")
			}
			return agentchannel.Pin{}
		}
		if cmd == 'A' && (current.Activated != prev.Activated+1 || current.DeniedProfile != prev.DeniedProfile+1) {
			t.Fatal("expected activation and refusal of the previous certificate")
		}
		if current.Policies != prev.Policies+1 || current.Last.Issuer != issuer {
			t.Fatal("unexpected policy count or device issuer")
		}
		requireRotationBinding(t, ctx, f, p, current.Last)
		return current.Last
	}
	original := []agentchannel.Pin{policy(a, clients[0], 'F', before), policy(a, clients[1], 'F', before)}
	if original[0].Leaf == original[1].Leaf {
		t.Fatal("shared device certificate")
	}
	tenant.Certificate, tenant.Key = next.Raw, newKey
	tenant.Previous = &previousIssuer{Certificate: old.Raw, RetireAt: time.Now().UTC().Add(24 * time.Hour)}
	b := start(successor, successorKey)
	if a.cmd.Process.Pid == b.cmd.Process.Pid {
		t.Fatal("missing second process")
	}
	time.Sleep(time.Second) // A successor profile must be strictly newer.
	clients[0].changeRoot(t, firstRoot, secondRoot, successor.Raw, false)
	policy(b, clients[0], 'X', before)
	clients[0].changeRoot(t, firstRoot, secondRoot, successor.Raw, true)
	if policy(b, clients[0], 'F', before) != original[0] {
		t.Fatal("root switch changed direct binding")
	}
	policy(a, clients[0], 'X', before)
	policy(b, clients[1], 'X', before)
	if policy(a, clients[1], 'F', before) != original[1] {
		t.Fatal("mixed roots changed peer binding")
	}
	t.Log("mixed roots: direct and CONNECT denied before HTTP, both matching routes usable")
	a.stop(t)
	a = start(successor, successorKey)
	front.target.Store(a)
	clients[1].changeRoot(t, firstRoot, secondRoot, successor.Raw, true)
	for i, p := range clients {
		if policy(a, p, 'F', before) != original[i] || policy(b, p, 'F', before) != original[i] {
			t.Fatal("unexpected binding after convergence")
		}
	}
	command := func(node *testReplica, p *fleetProbe, cmd, ack byte) {
		t.Helper()
		front.target.Store(node)
		p.send(t, cmd)
		var got byte
		p.receive(t, &got)
		if got != ack {
			t.Fatal("missing acknowledgement")
		}
	}
	stage := func(node *testReplica, p *fleetProbe, active agentchannel.Pin) {
		t.Helper()
		issued := node.stats(t).Staged
		command(node, p, 'S', 'S')
		var pending bool
		err := f.admin.QueryRow(ctx, `SELECT pending_cert_hash IS NOT NULL AND pending_credential_hash=credential_hash AND active_cert_sha384=$3 FROM devices WHERE organization_id=$1 AND id=$2 AND status='approved'`, org, p.id, active.Leaf[:]).Scan(&pending)
		if err != nil || !pending || node.stats(t).Staged != issued+1 {
			t.Fatal("missing pending certificate", err)
		}
	}
	var renewed [2]agentchannel.Pin
	for i, p := range clients {
		from, to := a, b
		if i == 1 {
			from, to = b, a
		}
		stage(from, p, original[i])
		renewed[i] = policy(to, p, 'A', after)
		denied := from.stats(t).DeniedProfile
		command(from, p, 'K', 'K')
		if from.stats(t).DeniedProfile != denied+1 || renewed[i].Leaf == original[i].Leaf || policy(from, p, 'F', after) != renewed[i] {
			t.Fatal("old certificate not retired on issuing replica")
		}
	}
	if renewed[0].Leaf == renewed[1].Leaf {
		t.Fatal("duplicate device certificates")
	}
	t.Log("cross-replica activation: both directions, retired credentials rejected by both processes")
	victim := clients[0]
	stage(a, victim, renewed[0])
	requireHTTP(t, f.call("POST", "/api/devices/"+victim.id+"/revoke", nil, f.sessionCookie, f.session.CSRF, f.config.AppURL, ""), 200)
	prior := b.stats(t)
	command(b, victim, 'V', 'V')
	if now := b.stats(t); now.DeniedActivation != prior.DeniedActivation+1 || now.DeniedRenewal != prior.DeniedRenewal+1 || now.Activated != prior.Activated || now.Staged != prior.Staged {
		t.Fatal("expected activation and recovery to be denied")
	}
	denied := a.stats(t).DeniedPolicy
	command(a, victim, 'R', 'D')
	if a.stats(t).DeniedPolicy != denied+1 {
		t.Fatal("revocation not enforced on issuing replica")
	}
	final := rotationCredential(t, ctx, f)
	defer clear(final)
	if policy(b, clients[1], 'F', after) != renewed[1] || policy(a, clients[1], 'F', after) != renewed[1] || !bytes.Equal(initial, final) {
		t.Fatal("revocation changed peer or deployment credential")
	}
	stopRotationClients(t, clients)
	a.stop(t)
	b.stop(t)
	t.Log("cross-replica revocation: activation, recovery and policy denied, peer and deployment key unchanged")
}
