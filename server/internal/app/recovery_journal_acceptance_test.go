package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func acceptanceRequestFor(t *testing.T, record recoveryJournalRecord, digest string) recoveryJournalAcceptanceRequest {
	t.Helper()
	hash, err := recoveryJournalAcceptedEnvelopeHash(record.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	return recoveryJournalAcceptanceRequest{1, record.Envelope.Instance, record.Envelope.EventID, hash, record.Sequence, digest, strings.Repeat("a", 64)}
}

func TestRecoveryJournalAcceptanceCryptographicScopeFreshnessAndDomain(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{71}, 32))
	signer := strings.Repeat("4", 32)
	request := recoveryJournalAcceptanceRequest{1, strings.Repeat("1", 32), strings.Repeat("2", 32), strings.Repeat("3", 64), 7, strings.Repeat("5", 64), strings.Repeat("6", 64)}
	now := time.Now()
	proof, err := signRecoveryJournalAcceptance(key, signer, request, now)
	if err != nil || verifyRecoveryJournalAcceptance(key.Public().(ed25519.PublicKey), signer, request, proof, now) != nil {
		t.Fatal("valid active acceptance refused", err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*recoveryJournalAcceptanceProof)
	}{
		{"version", func(p *recoveryJournalAcceptanceProof) { p.Request.Version++ }},
		{"instance", func(p *recoveryJournalAcceptanceProof) { p.Request.Instance = strings.Repeat("9", 32) }},
		{"event", func(p *recoveryJournalAcceptanceProof) { p.Request.EventID = strings.Repeat("9", 32) }},
		{"envelope", func(p *recoveryJournalAcceptanceProof) { p.Request.EnvelopeHash = strings.Repeat("9", 64) }},
		{"sequence", func(p *recoveryJournalAcceptanceProof) { p.Request.Sequence++ }},
		{"record", func(p *recoveryJournalAcceptanceProof) { p.Request.Hash = strings.Repeat("9", 64) }},
		{"challenge", func(p *recoveryJournalAcceptanceProof) { p.Request.Challenge = strings.Repeat("9", 64) }},
		{"retired-signer", func(p *recoveryJournalAcceptanceProof) { p.SigningKey = strings.Repeat("9", 32) }},
		{"expired", func(p *recoveryJournalAcceptanceProof) { p.Issued = now.Unix() - 5; p.Expires = p.Issued + 5 }},
		{"future", func(p *recoveryJournalAcceptanceProof) { p.Issued = now.Unix() + 3; p.Expires = p.Issued + 5 }},
		{"lifetime", func(p *recoveryJournalAcceptanceProof) { p.Expires++ }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := proof
			test.mutate(&changed)
			changed.Signature = nil
			wire, _ := json.Marshal(changed)
			changed.Signature = ed25519.Sign(key, append([]byte(recoveryJournalAcceptanceDomain), wire...))
			if verifyRecoveryJournalAcceptance(key.Public().(ed25519.PublicKey), signer, request, changed, now) == nil {
				t.Fatal("signed foreign or stale acceptance passed")
			}
		})
	}
	wrong := proof
	wrong.Signature = bytes.Clone(proof.Signature)
	wrong.Signature[0] ^= 1
	if verifyRecoveryJournalAcceptance(key.Public().(ed25519.PublicKey), signer, request, wrong, now) == nil {
		t.Fatal("modified signature passed")
	}
	unsigned := proof
	unsigned.Signature = nil
	wire, _ := json.Marshal(unsigned)
	for _, domain := range []string{"milvago/recovery/head/v1\x00", "milvago/recovery/record/v1\x00", "milvago/recovery/conditional-rejection/v1\x00"} {
		if ed25519.Verify(key.Public().(ed25519.PublicKey), append([]byte(domain), wire...), proof.Signature) {
			t.Fatal("acceptance signature crossed protocol domain")
		}
	}
	for _, wire := range [][]byte{[]byte(`{"accepted":[],"signing_key":"x"}`), []byte(`{"v":1,"v":1}`), []byte(`{"accepted":{},"unknown":1}`), bytes.Repeat([]byte(" "), recoveryJournalAcceptanceLimit+1), []byte{0x89, 'P', 'N', 'G'}} {
		var p recoveryJournalAcceptanceProof
		if decodeRecoveryJournalJSON(wire, &p) == nil && verifyRecoveryJournalAcceptance(key.Public().(ed25519.PublicKey), signer, request, p, now) == nil {
			t.Fatal("invalid proof wire passed")
		}
	}
}

func TestRecoveryJournalAcceptanceRequiresActualRecordAndActiveDurableSource(t *testing.T) {
	f, client, _, tlsFixture := conditionalDecisionFixture(t)
	ctx := context.Background()
	record, err := client.append(ctx, f.event(t, strings.Repeat("2", 32)))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := verifyRecoveryJournalRecord(client.publicKeys[record.SigningKey], record.SigningKey, client.instance, record.Sequence, record.Previous, record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.acceptedProof(ctx, record, digest); err != nil {
		t.Fatal("committed receipt not attested", err)
	}
	request := acceptanceRequestFor(t, record, digest)
	for _, change := range []func(*recoveryJournalAcceptanceRequest){
		func(r *recoveryJournalAcceptanceRequest) { r.EventID = strings.Repeat("9", 32) }, func(r *recoveryJournalAcceptanceRequest) { r.Sequence++ },
		func(r *recoveryJournalAcceptanceRequest) { r.Hash = strings.Repeat("9", 64) }, func(r *recoveryJournalAcceptanceRequest) { r.EnvelopeHash = strings.Repeat("9", 64) },
		func(r *recoveryJournalAcceptanceRequest) { r.Instance = strings.Repeat("9", 32) },
	} {
		changed := request
		change(&changed)
		if p, err := f.store.acceptedProof(ctx, changed); err == nil || len(p.Signature) != 0 {
			t.Fatal("source signed a record it did not accept")
		}
	}
	for _, operation := range []string{"wal", "commit"} {
		t.Run(operation, func(t *testing.T) {
			config := f.runtime.Config()
			tracer := &conditionalDecisionCancel{operation: operation}
			config.ConnConfig.Tracer = tracer
			pool, err := pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			fault := *f.store
			fault.pool = pool
			if p, err := fault.acceptedProof(ctx, request); err == nil || len(p.Signature) != 0 || tracer.calls.Load() != 1 {
				t.Fatal("uncertain durability produced signed acceptance", err, tracer.calls.Load())
			}
		})
	}
	rotated := *f.store
	rotated.signingKey = strings.Repeat("8", 32)
	rotated.privateKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{72}, 32))
	rotated.publicKeys = map[string]ed25519.PublicKey{record.SigningKey: f.store.publicKeys[record.SigningKey], rotated.signingKey: rotated.privateKey.Public().(ed25519.PublicKey)}
	service := startRecoveryJournalHTTPFixture(t, &rotated, tlsFixture)
	active, err := newRecoveryJournalClient(service.URL, rotated.instance, rotated.signingKey, rotated.publicKeys, tlsFixture.client, tlsFixture.roots)
	if err != nil {
		t.Fatal(err)
	}
	defer active.http.CloseIdleConnections()
	proof, err := active.acceptedProof(ctx, record, digest)
	if err != nil || proof.SigningKey != rotated.signingKey || record.SigningKey == rotated.signingKey {
		t.Fatal("historical receipt did not survive active key rotation", err)
	}
	if p, err := client.acceptedProof(ctx, record, strings.Repeat("9", 64)); err == nil || len(p.Signature) != 0 {
		t.Fatal("client accepted mismatched record digest")
	}
	legacy := startRecoveryJournalHTTPFixture(t, conditionalLegacyAuthority{f.store}, tlsFixture)
	closed := conditionalDecisionClient(t, f, legacy, tlsFixture)
	if p, err := closed.acceptedProof(ctx, record, digest); err == nil || len(p.Signature) != 0 {
		t.Fatal("missing capability fell back to legacy acceptance")
	}
}

type acceptanceTransport struct {
	base   http.RoundTripper
	before func() error
}

func (tr acceptanceTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == "/v1/accepted-proof" {
		if err := tr.before(); err != nil {
			return nil, err
		}
	}
	return tr.base.RoundTrip(r)
}

func TestRecoveryBootAnchorCurrentAcceptanceReleasesSQLRechecksBootAndRetriesOffline(t *testing.T) {
	for _, mode := range []string{"online-then-offline-retry", "offline-new", "boot-changed-during-rpc"} {
		t.Run(mode, func(t *testing.T) {
			f := newBootAnchorFixture(t, true)
			ctx := context.Background()
			fact := recoveryJournalFact{Version: 1, Organization: f.p.org, TargetType: "business", FloorMicros: time.Now().Add(-time.Hour).UnixMicro()}
			record, digest := f.accepted(t, "retention_floor", fact)
			before := f.snapshot(t)
			client := *f.store.client
			httpClient := *client.http
			client.http = &httpClient
			calls := 0
			var blockedSnapshot string
			httpClient.Transport = acceptanceTransport{client.http.Transport, func() error {
				calls++
				if acquired := f.p.admin.Stat().AcquiredConns(); acquired != 0 {
					return errors.New("application SQL connection held across acceptance RPC")
				}
				if mode == "offline-new" {
					return errors.New("synthetic journal outage")
				}
				if mode == "boot-changed-during-rpc" {
					other := *f.target
					other.boot = strings.Repeat("6", 32)
					if _, err := other.beginRecovery(ctx); err != nil {
						return err
					}
					blockedSnapshot = f.snapshot(t)
				}
				return nil
			}}
			f.target.setCurrentJournalSource(&client)
			err := f.api.applyCurrentFact(ctx, f.cursor, record, digest, fact)
			if calls != 1 {
				t.Fatal("new receipt did not consult current independent source", calls, err)
			}
			if mode == "online-then-offline-retry" {
				if err != nil || f.floor(t) != fact.FloorMicros {
					t.Fatal("valid source-bound current fact failed", err)
				}
				after := f.snapshot(t)
				f.target.setCurrentJournalSource(nil)
				if err = f.api.applyCurrentFact(ctx, f.cursor, record, digest, fact); err != nil || f.snapshot(t) != after || calls != 1 {
					t.Fatal("exact already applied receipt changed state or needed network", err)
				}
			} else {
				if err == nil {
					t.Fatal("uncertain source or changed boot authorized application")
				}
				expected := before
				if mode == "boot-changed-during-rpc" {
					expected = blockedSnapshot
					if expected == "" {
						t.Fatal("boot transition never completed during RPC")
					}
				}
				if f.snapshot(t) != expected {
					t.Fatal("refused current application changed floor or checkpoint")
				}
			}
		})
	}
}
