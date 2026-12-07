package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type conditionalDecisionResolver interface {
	resolveConditional(context.Context, recoveryJournalEnvelope) (recoveryJournalRecord, []byte, error)
}

func requireConditionalDecision(t *testing.T, client *recoveryJournalClient) conditionalDecisionResolver {
	t.Helper()
	resolver, ok := any(client).(conditionalDecisionResolver)
	if !ok {
		t.Fatal("signed conditional decision resolution is unavailable")
	}
	return resolver
}

type conditionalRejectionTestWire struct {
	Version          int    `json:"v"`
	Instance         string `json:"instance"`
	EventID          string `json:"event"`
	EnvelopeHash     string `json:"envelope_hash"`
	SigningKey       string `json:"signing_key"`
	ExpectedSequence uint64 `json:"expected_sequence"`
	ExpectedHash     string `json:"expected_hash"`
	Sequence         uint64 `json:"head_sequence"`
	Hash             string `json:"head_hash"`
	Challenge        string `json:"challenge"`
	Issued           int64  `json:"issued"`
	Expires          int64  `json:"expires"`
	Signature        []byte `json:"signature,omitempty"`
}

type conditionalDecisionTestRequest struct {
	Event     recoveryJournalEnvelope `json:"event"`
	Challenge any                     `json:"challenge"`
}

type conditionalDecisionTestOutcome struct {
	Record    *recoveryJournalRecord        `json:"record,omitempty"`
	Rejection *conditionalRejectionTestWire `json:"rejection,omitempty"`
}

func conditionalDecisionClient(t *testing.T, f *recoveryJournalStorageFixture, service *httptest.Server, tlsFixture recoveryJournalTLSFixture) *recoveryJournalClient {
	t.Helper()
	client, err := newRecoveryJournalClient(service.URL, f.store.instance, f.store.signingKey, f.store.publicKeys, tlsFixture.client, tlsFixture.roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.http.CloseIdleConnections)
	return client
}

func conditionalDecisionFixture(t *testing.T) (*recoveryJournalStorageFixture, *recoveryJournalClient, *httptest.Server, recoveryJournalTLSFixture) {
	t.Helper()
	requireConditionalDecision(t, &recoveryJournalClient{})
	f := newRecoveryJournalStorageFixture(t)
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, f.store, tlsFixture)
	return f, conditionalDecisionClient(t, f, service, tlsFixture), service, tlsFixture
}

func assertConditionalRejection(t *testing.T, client *recoveryJournalClient, event recoveryJournalEnvelope, wire []byte) conditionalRejectionTestWire {
	t.Helper()
	var proof conditionalRejectionTestWire
	if err := decodeRecoveryJournalJSON(wire, &proof); err != nil {
		t.Fatal("missing canonical negative proof", err)
	}
	encoded, _ := json.Marshal(event)
	digest := sha256.Sum256(append([]byte("milvago/recovery/conditional-envelope/v1\x00"), encoded...))
	if proof.Version != 1 || proof.Instance != event.Instance || proof.EventID != event.EventID || proof.EnvelopeHash != hex.EncodeToString(digest[:]) || proof.ExpectedSequence != event.ExpectedSequence || proof.ExpectedHash != event.ExpectedHash || proof.SigningKey != client.signingKey || !recoveryJournalCheckpoint(proof.Sequence, proof.Hash) || proof.Sequence < event.ExpectedSequence || event.follows(proof.Sequence, proof.Hash) || !recoveryJournalHex(proof.Challenge, 64) || proof.Challenge == recoveryJournalRootHash || proof.Issued < 1 || proof.Expires != proof.Issued+5 {
		t.Fatal("negative proof is not bound to this exact permanently stale proposal")
	}
	signature := proof.Signature
	proof.Signature = nil
	unsigned, _ := json.Marshal(proof)
	proof.Signature = signature
	if !ed25519.Verify(client.publicKeys[proof.SigningKey], append([]byte("milvago/recovery/conditional-rejection/v1\x00"), unsigned...), signature) {
		t.Fatal("negative result lacks the journal signature")
	}
	return proof
}

func TestRecoveryJournalConditionalDecisionSignedRejectionBindsExactCiphertext(t *testing.T) {
	f, client, _, _ := conditionalDecisionFixture(t)
	ctx := context.Background()
	resolver := requireConditionalDecision(t, client)
	first, err := client.append(ctx, f.event(t, strings.Repeat("2", 32)))
	if err != nil {
		t.Fatal(err)
	}
	event := conditionalRecoveryJournalEvent(t, f, strings.Repeat("3", 32), 0, recoveryJournalRootHash)
	record, wire, err := resolver.resolveConditional(ctx, event)
	if err != nil || record.Sequence != 0 || len(wire) == 0 {
		t.Fatal("stale decision did not yield its signed refusal", err)
	}
	proof := assertConditionalRejection(t, client, event, wire)
	digest, err := verifyRecoveryJournalRecord(client.publicKeys[first.SigningKey], first.SigningKey, client.instance, 1, first.Previous, first)
	if err != nil || proof.Sequence != 1 || proof.Hash != digest {
		t.Fatal("proof names a head different from the actual accepted record", err)
	}
	head, err := client.head(ctx, 1, digest)
	if err != nil || head.Sequence != 1 {
		t.Fatal("refusal allocated a journal sequence", err)
	}
	future := conditionalRecoveryJournalEvent(t, f, strings.Repeat("4", 32), 2, strings.Repeat("d", 64))
	if record, proof, err := resolver.resolveConditional(ctx, future); err == nil || record.Sequence != 0 || len(proof) != 0 {
		t.Fatal("a future predecessor was permanently rejected before it could exist")
	}
	if record, proof, err := resolver.resolveConditional(ctx, f.event(t, strings.Repeat("5", 32))); err == nil || record.Sequence != 0 || len(proof) != 0 {
		t.Fatal("unconditional envelope entered the conditional protocol")
	}
	t.Log("CONDITIONAL-DECISION ciphertext_bound=true signed_absence=true no_sequence_allocated=true future_is_undecided=true")
}

type conditionalDecisionLostReply struct {
	transport http.RoundTripper
	lost      atomic.Bool
}

func (l *conditionalDecisionLostReply) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := l.transport.RoundTrip(r)
	if err == nil && r.URL.Path == "/v1/conditional-decision" && l.lost.CompareAndSwap(false, true) {
		response.Body.Close()
		return nil, io.ErrUnexpectedEOF
	}
	return response, err
}

func TestRecoveryJournalConditionalDecisionConcurrentWinnerLostReplyAndRotation(t *testing.T) {
	f, client, service, tlsFixture := conditionalDecisionFixture(t)
	ctx := context.Background()
	resolver := requireConditionalDecision(t, client)
	a := conditionalRecoveryJournalEvent(t, f, strings.Repeat("2", 32), 0, recoveryJournalRootHash)
	b := conditionalRecoveryJournalEvent(t, f, strings.Repeat("3", 32), 0, recoveryJournalRootHash)
	type outcome struct {
		event  recoveryJournalEnvelope
		record recoveryJournalRecord
		proof  []byte
		err    error
	}
	results := make(chan outcome, 2)
	for _, event := range []recoveryJournalEnvelope{a, b} {
		go func() {
			record, proof, err := resolver.resolveConditional(ctx, event)
			results <- outcome{event, record, proof, err}
		}()
	}
	var winner recoveryJournalRecord
	var loser recoveryJournalEnvelope
	accepted, rejected := 0, 0
	for range 2 {
		result := <-results
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.record.Sequence != 0 {
			accepted++
			winner = result.record
		} else {
			rejected++
			loser = result.event
			assertConditionalRejection(t, client, result.event, result.proof)
		}
	}
	if accepted != 1 || rejected != 1 || winner.Sequence != 1 {
		t.Fatal("conditional race did not choose exactly one durable winner", accepted, rejected)
	}
	digest, err := verifyRecoveryJournalRecord(client.publicKeys[winner.SigningKey], winner.SigningKey, client.instance, winner.Sequence, winner.Previous, winner)
	if err != nil {
		t.Fatal(err)
	}
	event := conditionalRecoveryJournalEvent(t, f, strings.Repeat("4", 32), 1, digest)
	copyClient := *client
	copyHTTP := *client.http
	copyHTTP.Transport = &conditionalDecisionLostReply{transport: client.http.Transport}
	copyClient.http = &copyHTTP
	if record, proof, err := requireConditionalDecision(t, &copyClient).resolveConditional(ctx, event); err == nil || record.Sequence != 0 || len(proof) != 0 {
		t.Fatal("lost accepted response was reported as a decision")
	}
	if record, err := client.append(ctx, f.event(t, strings.Repeat("5", 32))); err != nil || record.Sequence != 3 {
		t.Fatal("lost reply did not leave its accepted record", err)
	}
	recovered, proof, err := requireConditionalDecision(t, &copyClient).resolveConditional(ctx, event)
	if err != nil || recovered.Sequence != 2 || len(proof) != 0 {
		t.Fatal("retry replaced an accepted decision with a negative result", err)
	}
	wanted, _ := json.Marshal(event)
	actual, _ := json.Marshal(recovered.Envelope)
	if !bytes.Equal(wanted, actual) {
		t.Fatal("accepted retry changed first ciphertext")
	}
	// Stop all serving goroutines before rotating the synthetic key ring.
	service.Close()
	client.http.CloseIdleConnections()
	oldKey := f.store.signingKey
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{47}, ed25519.SeedSize))
	f.store.privateKey = private
	f.store.signingKey = strings.Repeat("8", 32)
	f.store.publicKeys = map[string]ed25519.PublicKey{oldKey: f.store.publicKeys[oldKey], f.store.signingKey: private.Public().(ed25519.PublicKey)}
	rotatedService := startRecoveryJournalHTTPFixture(t, f.store, tlsFixture)
	rotated := conditionalDecisionClient(t, f, rotatedService, tlsFixture)
	if record, proof, err := requireConditionalDecision(t, rotated).resolveConditional(ctx, event); err != nil || record.Sequence != 2 || len(proof) != 0 {
		t.Fatal("rotation lost a historical accepted receipt", err)
	}
	_, wire, err := requireConditionalDecision(t, rotated).resolveConditional(ctx, loser)
	if err != nil {
		t.Fatal(err)
	}
	assertConditionalRejection(t, rotated, loser, wire)
	staleClient := *rotated
	staleClient.signingKey = oldKey
	if _, wire, err := requireConditionalDecision(t, &staleClient).resolveConditional(ctx, loser); err == nil || len(wire) != 0 {
		t.Fatal("fresh refusal accepted a retired signing identity")
	}
	t.Log("CONDITIONAL-DECISION one_winner=true accepted_reply_loss_recovered=true first_ciphertext=true historical_receipt_after_rotation=true")
}

type conditionalDecisionMutator struct {
	transport http.RoundTripper
	change    func(*http.Response, []byte) []byte
}

func (m conditionalDecisionMutator) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := m.transport.RoundTrip(r)
	if err != nil {
		return response, err
	}
	wire, err := io.ReadAll(io.LimitReader(response.Body, recoveryJournalWireLimit+1))
	response.Body.Close()
	if err != nil {
		return nil, err
	}
	wire = m.change(response, wire)
	response.Body = io.NopCloser(bytes.NewReader(wire))
	response.ContentLength = int64(len(wire))
	return response, nil
}

func TestRecoveryJournalConditionalDecisionClientRejectsUnsignedTamperedAndAmbiguousOutcomes(t *testing.T) {
	f, client, _, _ := conditionalDecisionFixture(t)
	ctx := context.Background()
	if _, err := client.append(ctx, f.event(t, strings.Repeat("2", 32))); err != nil {
		t.Fatal(err)
	}
	event := conditionalRecoveryJournalEvent(t, f, strings.Repeat("3", 32), 0, recoveryJournalRootHash)
	changes := map[string]func(*http.Response, []byte) []byte{
		"unsigned conflict":     func(r *http.Response, b []byte) []byte { r.StatusCode = 409; return b },
		"unsigned precondition": func(r *http.Response, b []byte) []byte { r.StatusCode = 412; return b },
		"content type":          func(r *http.Response, b []byte) []byte { r.Header.Set("Content-Type", "text/plain"); return b },
		"encoding":              func(r *http.Response, b []byte) []byte { r.Header.Set("Content-Encoding", "gzip"); return b },
		"oversized":             func(_ *http.Response, _ []byte) []byte { return bytes.Repeat([]byte{'x'}, recoveryJournalWireLimit+1) },
		"empty":                 func(_ *http.Response, _ []byte) []byte { return []byte(`{}`) },
		"null":                  func(_ *http.Response, _ []byte) []byte { return []byte(`{"rejection":null}`) },
		"trailing":              func(_ *http.Response, b []byte) []byte { return append(b, []byte(`{}`)...) },
		"duplicate": func(_ *http.Response, b []byte) []byte {
			return append(append([]byte(`{"rejection":null,`), b[1:]...), []byte{}...)
		},
		"both outcomes": func(_ *http.Response, b []byte) []byte { return append([]byte(`{"record":{},`), b[1:]...) },
	}
	for key, value := range map[string]any{"instance": strings.Repeat("f", 32), "event": strings.Repeat("f", 32), "envelope_hash": strings.Repeat("f", 64), "challenge": strings.Repeat("f", 64), "expected_sequence": 1, "expected_hash": strings.Repeat("f", 64), "head_sequence": 0, "head_hash": recoveryJournalRootHash, "issued": 1, "expires": 1, "signing_key": strings.Repeat("f", 32), "signature": "AA==", "unknown": "image/png"} {
		changes[key] = func(_ *http.Response, b []byte) []byte {
			var output map[string]map[string]any
			if json.Unmarshal(b, &output) != nil {
				t.Fatal("fixture did not return a structured rejection")
			}
			output["rejection"][key] = value
			wire, _ := json.Marshal(output)
			if key == "unknown" {
				return wire
			}
			var canonical conditionalDecisionTestOutcome
			if err := json.Unmarshal(wire, &canonical); err != nil {
				t.Fatal("invalid test mutation", err)
			}
			wire, _ = json.Marshal(canonical)
			return wire
		}
	}
	for name, change := range map[string]func(*conditionalRejectionTestWire){
		"signed expired": func(p *conditionalRejectionTestWire) {
			p.Issued = time.Now().Add(-time.Minute).Unix()
			p.Expires = p.Issued + 5
		},
		"signed future": func(p *conditionalRejectionTestWire) {
			p.Issued = time.Now().Add(time.Minute).Unix()
			p.Expires = p.Issued + 5
		},
		"signed long lifetime":    func(p *conditionalRejectionTestWire) { p.Expires = p.Issued + 6 },
		"signed still acceptable": func(p *conditionalRejectionTestWire) { p.Sequence = 0; p.Hash = recoveryJournalRootHash },
	} {
		changes[name] = func(_ *http.Response, b []byte) []byte {
			var outcome conditionalDecisionTestOutcome
			if err := json.Unmarshal(b, &outcome); err != nil || outcome.Rejection == nil {
				t.Fatal("missing test proof", err)
			}
			change(outcome.Rejection)
			outcome.Rejection.Signature = nil
			unsigned, _ := json.Marshal(outcome.Rejection)
			outcome.Rejection.Signature = ed25519.Sign(f.store.privateKey, append([]byte("milvago/recovery/conditional-rejection/v1\x00"), unsigned...))
			wire, _ := json.Marshal(outcome)
			return wire
		}
	}
	var saved []byte
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			copyClient := *client
			copyHTTP := *client.http
			copyHTTP.Transport = conditionalDecisionMutator{client.http.Transport, change}
			copyClient.http = &copyHTTP
			if record, proof, err := requireConditionalDecision(t, &copyClient).resolveConditional(ctx, event); err == nil || record.Sequence != 0 || len(proof) != 0 {
				t.Fatal("unverified response became a permanent disposition")
			}
		})
	}
	copyClient := *client
	copyHTTP := *client.http
	copyHTTP.Transport = conditionalDecisionMutator{client.http.Transport, func(_ *http.Response, b []byte) []byte {
		if saved == nil {
			saved = bytes.Clone(b)
		}
		return saved
	}}
	copyClient.http = &copyHTTP
	if _, wire, err := requireConditionalDecision(t, &copyClient).resolveConditional(ctx, event); err != nil || len(wire) == 0 {
		t.Fatal("first challenged proof was refused", err)
	}
	if _, wire, err := requireConditionalDecision(t, &copyClient).resolveConditional(ctx, event); err == nil || len(wire) != 0 {
		t.Fatal("a prior challenge was replayed as a fresh refusal")
	}
	for _, challenge := range []any{"", recoveryJournalRootHash, "image/png", map[string]string{"image": "png"}} {
		var wire json.RawMessage
		if err := client.request(ctx, "/v1/conditional-decision", conditionalDecisionTestRequest{event, challenge}, &wire, recoveryJournalWireLimit); err == nil {
			t.Fatal("invalid challenge reached decision authority")
		}
	}
	t.Log("CONDITIONAL-DECISION tampering_refused=true unsigned_status_not_a_decision=true challenge_replay_refused=true")
}

type conditionalLegacyAuthority struct{ recoveryJournalAuthority }

type conditionalDecisionCancel struct {
	operation string
	calls     atomic.Int32
}

func (tracer *conditionalDecisionCancel) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if tracer.operation == "wal" && strings.Contains(data.SQL, "pg_logical_emit_message(") || tracer.operation == "commit" && data.SQL == "commit" {
		tracer.calls.Add(1)
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		return canceled
	}
	return ctx
}
func (*conditionalDecisionCancel) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestRecoveryJournalConditionalDecisionMissingCapabilityAndFutureCannotBecomeRejection(t *testing.T) {
	f, client, _, tlsFixture := conditionalDecisionFixture(t)
	ctx := context.Background()
	service := startRecoveryJournalHTTPFixture(t, conditionalLegacyAuthority{f.store}, tlsFixture)
	legacy := conditionalDecisionClient(t, f, service, tlsFixture)
	event := conditionalRecoveryJournalEvent(t, f, strings.Repeat("2", 32), 0, recoveryJournalRootHash)
	if record, proof, err := requireConditionalDecision(t, legacy).resolveConditional(ctx, event); err == nil || record.Sequence != 0 || len(proof) != 0 {
		t.Fatal("missing proof capability used legacy append")
	}
	head, err := client.head(ctx, 0, recoveryJournalRootHash)
	if err != nil || head.Sequence != 0 {
		t.Fatal("unsupported endpoint allocated a record", err)
	}
	var output json.RawMessage
	if err = client.request(ctx, "/v1/conditional-decision", conditionalDecisionTestRequest{event, strings.Repeat("a", 64)}, &output, recoveryJournalWireLimit); err != nil {
		t.Fatal(err)
	}
	var outcome struct {
		Record    *recoveryJournalRecord        `json:"record,omitempty"`
		Rejection *conditionalRejectionTestWire `json:"rejection,omitempty"`
	}
	if err = decodeRecoveryJournalJSON(output, &outcome); err != nil || outcome.Record == nil || outcome.Rejection != nil {
		t.Fatal("valid decision did not return the accepted record", err)
	}
	if _, proof, err := requireConditionalDecision(t, client).resolveConditional(ctx, event); err != nil || len(proof) != 0 {
		t.Fatal("accepted candidate was falsely rejected", err)
	}
	stale := conditionalRecoveryJournalEvent(t, f, strings.Repeat("3", 32), 0, recoveryJournalRootHash)
	for _, operation := range []string{"wal", "commit"} {
		t.Run(operation+"-failure-cannot-sign-absence", func(t *testing.T) {
			cfg := f.runtime.Config()
			cfg.MaxConns = 1
			tracer := &conditionalDecisionCancel{operation: operation}
			cfg.ConnConfig.Tracer = tracer
			pool, err := pgxpool.NewWithConfig(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(pool.Close)
			store := *f.store
			store.pool = pool
			service := startRecoveryJournalHTTPFixture(t, &store, tlsFixture)
			copyClient := conditionalDecisionClient(t, f, service, tlsFixture)
			if record, proof, err := requireConditionalDecision(t, copyClient).resolveConditional(ctx, stale); err == nil || record.Sequence != 0 || len(proof) != 0 {
				t.Fatal("unconfirmed durable prefix became a signed absence", err)
			}
			if tracer.calls.Load() != 1 {
				t.Fatal("durability fault did not reach its exact operation", tracer.calls.Load())
			}
		})
	}
	t.Logf("CONDITIONAL-DECISION missing_capability_closed=true acceptance_wins=true proof_freshness_seconds=%d", int(5*time.Second/time.Second))
}
