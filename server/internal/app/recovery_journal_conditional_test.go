package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// Build the canonical proposed wire shape without requiring new Go fields, so
// the regression also runs against the previous protocol implementation.
func conditionalRecoveryJournalEvent(t *testing.T, f *recoveryJournalStorageFixture, id string, sequence uint64, previous string) recoveryJournalEnvelope {
	t.Helper()
	base := recoveryJournalTestEvent()
	base.Instance, base.EventID, base.Kind = f.store.instance, id, "revoke_identity"
	wire, err := json.Marshal(struct {
		Version          int    `json:"v"`
		Instance         string `json:"instance"`
		EventID          string `json:"event"`
		KeyID            string `json:"key"`
		Kind             string `json:"kind"`
		ExpectedSequence uint64 `json:"expected_sequence,omitempty"`
		ExpectedHash     string `json:"expected_hash,omitempty"`
		Ciphertext       []byte `json:"ciphertext"`
	}{base.Version, base.Instance, base.EventID, base.KeyID, base.Kind, sequence, previous, nil})
	if err != nil {
		t.Fatal(err)
	}
	var event recoveryJournalEnvelope
	if err := decodeRecoveryJournalJSON(wire, &event); err != nil {
		t.Fatal("conditional journal envelope is not supported", err)
	}
	event, err = sealRecoveryJournalEvent(f.master, event, []byte(`{"decision":"synthetic-conditional-decision"}`))
	if err != nil {
		t.Fatal(err)
	}
	return event
}

func TestRecoveryJournalConditionalAppendRejectsStaleHeadWithoutAllocatingRecord(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	ctx := context.Background()
	first := conditionalRecoveryJournalEvent(t, f, "22222222222222222222222222222222", 0, recoveryJournalRootHash)
	if record, err := f.store.append(ctx, first); err != nil || record.Sequence != 1 {
		t.Fatal("first conditional decision did not commit", record.Sequence, err)
	}
	stale := conditionalRecoveryJournalEvent(t, f, "33333333333333333333333333333333", 0, recoveryJournalRootHash)
	if record, err := f.store.append(ctx, stale); !errors.Is(err, errRecoveryJournalHeadChanged) || record.Sequence != 0 {
		t.Fatal("stale authorization history appended a decision", record.Sequence, err)
	}
	challenge, err := newRecoveryJournalChallenge()
	if err != nil {
		t.Fatal(err)
	}
	head, err := f.store.head(ctx, challenge)
	if err != nil || head.Sequence != 1 {
		t.Fatal("rejected conditional decision changed the journal head", head.Sequence, err)
	}
	fresh := conditionalRecoveryJournalEvent(t, f, "44444444444444444444444444444444", head.Sequence, head.Hash)
	if record, err := f.store.append(ctx, fresh); err != nil || record.Sequence != 2 || record.Previous != head.Hash {
		t.Fatal("newly authorized decision could not extend the unchanged head", record.Sequence, err)
	}
}

func TestRecoveryJournalConditionalMetadataPreservesLegacyWireAndBindsEncryption(t *testing.T) {
	event := recoveryJournalTestEvent()
	metadata, err := event.metadata()
	legacy, _ := json.Marshal(struct {
		Version  int    `json:"v"`
		Instance string `json:"instance"`
		EventID  string `json:"event"`
		KeyID    string `json:"key"`
		Kind     string `json:"kind"`
	}{event.Version, event.Instance, event.EventID, event.KeyID, event.Kind})
	if err != nil || !bytes.Equal(metadata, legacy) {
		t.Fatal("conditional support changed legacy authenticated metadata", err)
	}
	oldWire, _ := json.Marshal(struct {
		Version    int    `json:"v"`
		Instance   string `json:"instance"`
		EventID    string `json:"event"`
		KeyID      string `json:"key"`
		Kind       string `json:"kind"`
		Ciphertext []byte `json:"ciphertext"`
	}{event.Version, event.Instance, event.EventID, event.KeyID, event.Kind, nil})
	newWire, _ := json.Marshal(event)
	if !bytes.Equal(oldWire, newWire) {
		t.Fatal("conditional support rewrote the canonical legacy envelope")
	}
	event.ExpectedSequence, event.ExpectedHash = 1, strings.Repeat("a", 64)
	master := bytes.Repeat([]byte{23}, 32)
	sealed, err := sealRecoveryJournalEvent(master, event, []byte("synthetic-private-decision"))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*recoveryJournalEnvelope){
		"sequence": func(e *recoveryJournalEnvelope) { e.ExpectedSequence++ },
		"hash":     func(e *recoveryJournalEnvelope) { e.ExpectedHash = strings.Repeat("b", 64) },
		"stripped": func(e *recoveryJournalEnvelope) { e.ExpectedSequence, e.ExpectedHash = 0, "" },
	} {
		changed := sealed
		change(&changed)
		if plaintext, err := openRecoveryJournalEvent(master, changed); err == nil || len(plaintext) != 0 {
			t.Fatal("encrypted decision survived a changed authorization context", name, err)
		}
	}
}

func TestRecoveryJournalConditionalMetadataRejectsMalformedHeadAndNoncanonicalZero(t *testing.T) {
	for _, cursor := range []recoveryJournalReplayCursor{
		{Sequence: 1, Hash: ""}, {Sequence: 0, Hash: strings.Repeat("a", 64)},
		{Sequence: 1, Hash: recoveryJournalRootHash}, {Sequence: 1, Hash: "image/png"},
		{Sequence: 1, Hash: strings.Repeat("A", 64)}, {Sequence: math.MaxUint64, Hash: strings.Repeat("a", 64)},
	} {
		event := recoveryJournalTestEvent()
		event.ExpectedSequence, event.ExpectedHash = cursor.Sequence, cursor.Hash
		if _, err := event.metadata(); err == nil {
			t.Fatal("malformed conditional checkpoint reached encryption", cursor)
		}
	}
	event := recoveryJournalTestEvent()
	event.ExpectedHash = recoveryJournalRootHash
	wire, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	wire = bytes.Replace(wire, []byte(`"expected_hash":`), []byte(`"expected_sequence":0,"expected_hash":`), 1)
	if err := decodeRecoveryJournalJSON(wire, &event); err == nil {
		t.Fatal("explicit optional zero introduced a second canonical representation")
	}
}

func TestRecoveryJournalConditionalRecordCannotBeSignedOrVerifiedAtAnotherPosition(t *testing.T) {
	record, private, master := recoveryJournalTestRecord(t)
	event := recoveryJournalTestEvent()
	event.ExpectedHash = recoveryJournalRootHash
	var err error
	record.Envelope, err = sealRecoveryJournalEvent(master, event, []byte("synthetic-private-decision"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signRecoveryJournalRecord(private, record); err != nil {
		t.Fatal("matching expected predecessor could not be signed", err)
	}
	record.Sequence, record.Previous = 2, strings.Repeat("a", 64)
	if _, err := signRecoveryJournalRecord(private, record); err == nil {
		t.Fatal("signer moved an authorized decision to another journal position")
	}
	record.Signature = nil
	unsigned, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	// A valid signing key still cannot turn a different predecessor into the
	// expected one. The verifier checks this independently from the signature.
	record.Signature = ed25519.Sign(private, append([]byte("milvago/recovery/record/v1\x00"), unsigned...))
	if _, err := verifyRecoveryJournalRecord(private.Public().(ed25519.PublicKey), record.SigningKey, record.Envelope.Instance, record.Sequence, record.Previous, record); err == nil {
		t.Fatal("a valid signature bypassed expected-head position validation")
	}
}

func TestRecoveryJournalConditionalStorageTriggerRejectsDirectInsertBypass(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	ctx := context.Background()
	event := conditionalRecoveryJournalEvent(t, f, "22222222222222222222222222222222", 1, strings.Repeat("a", 64))
	record := recoveryJournalRecord{Envelope: event, SigningKey: f.store.signingKey, Sequence: 1, Previous: recoveryJournalRootHash}
	unsigned, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	record.Signature = ed25519.Sign(f.store.privateKey, append([]byte("milvago/recovery/record/v1\x00"), unsigned...))
	wire, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append([]byte("milvago/recovery/hash/v1\x00"), wire...))
	tx, err := f.store.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	_, err = tx.Exec(ctx, `INSERT INTO public.recovery_journal_records(instance,sequence,event_id,signing_key,record,record_hash)
 VALUES($1,$2,$3,$4,$5,$6)`, f.store.instance, record.Sequence, event.EventID, record.SigningKey, wire, digest[:])
	var postgres *pgconn.PgError
	if !errors.As(err, &postgres) || postgres.Code != "23514" {
		t.Fatal("direct runtime INSERT bypassed expected predecessor validation", err)
	}
}

func TestRecoveryJournalConditionalHTTPDistinguishesStaleAuthorizationAndConflict(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, f.store, tlsFixture)
	client, err := newRecoveryJournalClient(service.URL, f.store.instance, f.store.signingKey, f.store.publicKeys, tlsFixture.client, tlsFixture.roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.http.CloseIdleConnections)
	ctx := context.Background()
	event := conditionalRecoveryJournalEvent(t, f, "22222222222222222222222222222222", 0, recoveryJournalRootHash)
	if _, err := client.append(ctx, event); err != nil {
		t.Fatal(err)
	}
	stale := conditionalRecoveryJournalEvent(t, f, "33333333333333333333333333333333", 0, recoveryJournalRootHash)
	if record, err := client.append(ctx, stale); !errors.Is(err, errRecoveryJournalHeadChanged) || record.Sequence != 0 {
		t.Fatal("HTTP client did not require fresh authorization after a changed head", record.Sequence, err)
	}
	wire, _ := json.Marshal(stale)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, service.URL+"/v1/append", bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.http.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
	_ = response.Body.Close()
	if response.StatusCode != http.StatusPreconditionFailed || response.Header.Get("Retry-After") != "" {
		t.Fatal("stale authorization was treated as an automatic retry", response.StatusCode)
	}
	changed := event
	changed.Ciphertext = bytes.Clone(event.Ciphertext)
	changed.Ciphertext[0] ^= 1
	if _, err := client.append(ctx, changed); !errors.Is(err, errRecoveryJournalConflict) {
		t.Fatal("immutable event conflict lost its separate HTTP meaning", err)
	}
}

func TestRecoveryJournalConditionalConcurrentAppendsHaveExactlyOneWinner(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	events := make([]recoveryJournalEnvelope, 4)
	for i, id := range []string{"22222222222222222222222222222222", "33333333333333333333333333333333", "44444444444444444444444444444444", "55555555555555555555555555555555"} {
		events[i] = conditionalRecoveryJournalEvent(t, f, id, 0, recoveryJournalRootHash)
	}
	var group sync.WaitGroup
	results := make(chan bool, len(events))
	for _, event := range events {
		group.Add(1)
		go func() {
			defer group.Done()
			record, err := f.store.append(context.Background(), event)
			results <- err == nil && record.Sequence == 1
		}()
	}
	group.Wait()
	close(results)
	winners := 0
	for won := range results {
		if won {
			winners++
		}
	}
	if winners != 1 {
		t.Fatal("conditional append did not serialize authorization history", winners)
	}
	challenge, err := newRecoveryJournalChallenge()
	if err != nil {
		t.Fatal(err)
	}
	if head, err := f.store.head(context.Background(), challenge); err != nil || head.Sequence != 1 {
		t.Fatal("concurrent losing decisions occupied journal positions", head.Sequence, err)
	}
}

func TestRecoveryJournalConditionalRetryKeepsReceiptAfterLaterRecords(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	ctx := context.Background()
	event := conditionalRecoveryJournalEvent(t, f, "22222222222222222222222222222222", 0, recoveryJournalRootHash)
	first, err := f.store.append(ctx, event)
	if err != nil {
		t.Fatal(err)
	}
	legacy := f.event(t, "33333333333333333333333333333333")
	if record, err := f.store.append(ctx, legacy); err != nil || record.Sequence != 2 {
		t.Fatal("legacy append could not follow a conditional record", record.Sequence, err)
	}
	retried, err := f.store.append(ctx, event)
	wanted, _ := json.Marshal(first)
	actual, _ := json.Marshal(retried)
	if err != nil || !bytes.Equal(wanted, actual) {
		t.Fatal("lost-receipt retry changed or refused the accepted decision", err)
	}
}
