package app

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

func recoveryJournalTestEvent() recoveryJournalEnvelope {
	return recoveryJournalEnvelope{Version: 1, Instance: strings.Repeat("1", 32), EventID: strings.Repeat("2", 32), KeyID: strings.Repeat("3", 32), Kind: "erase_subject"}
}

func recoveryJournalTestRecord(t *testing.T) (recoveryJournalRecord, ed25519.PrivateKey, []byte) {
	t.Helper()
	master := bytes.Repeat([]byte{23}, 32)
	event, err := sealRecoveryJournalEvent(master, recoveryJournalTestEvent(), []byte(`{"subject":"synthetic-private-subject"}`))
	if err != nil {
		t.Fatal(err)
	}
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{17}, ed25519.SeedSize))
	record, err := signRecoveryJournalRecord(private, recoveryJournalRecord{Envelope: event, SigningKey: strings.Repeat("4", 32), Sequence: 1, Previous: recoveryJournalRootHash})
	if err != nil {
		t.Fatal(err)
	}
	return record, private, master
}

func TestRecoveryJournalProtocolEncryptedChainAndIndependentKeyRotation(t *testing.T) {
	record, private, master := recoveryJournalTestRecord(t)
	public := private.Public().(ed25519.PublicKey)
	previous := recoveryJournalRootHash
	for sequence := uint64(1); sequence <= 3; sequence++ {
		if sequence > 1 {
			event := recoveryJournalTestEvent()
			event.EventID = strings.Repeat(string(rune('4'+sequence)), 32)
			if sequence == 3 {
				master = bytes.Repeat([]byte{29}, 32)
				event.KeyID = strings.Repeat("8", 32)
				private = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{31}, ed25519.SeedSize))
				public = private.Public().(ed25519.PublicKey)
				record.SigningKey = strings.Repeat("9", 32)
			}
			var err error
			record.Envelope, err = sealRecoveryJournalEvent(master, event, []byte(`{"subject":"synthetic-private-subject"}`))
			if err != nil {
				t.Fatal(err)
			}
			record.Sequence, record.Previous = sequence, previous
			record, err = signRecoveryJournalRecord(private, record)
			if err != nil {
				t.Fatal(err)
			}
		}
		wire, err := json.Marshal(record)
		if err != nil || bytes.Contains(wire, []byte("synthetic-private-subject")) {
			t.Fatal("journal wire exposed plaintext", err)
		}
		var decoded recoveryJournalRecord
		if err = decodeRecoveryJournalJSON(wire, &decoded); err != nil {
			t.Fatal(err)
		}
		previous, err = verifyRecoveryJournalRecord(public, record.SigningKey, record.Envelope.Instance, sequence, previous, decoded)
		if err != nil || !recoveryJournalHex(previous, 64) || previous == recoveryJournalRootHash {
			t.Fatal("authenticated chain did not advance", sequence, err)
		}
		plain, err := openRecoveryJournalEvent(master, decoded.Envelope)
		if err != nil || string(plain) != `{"subject":"synthetic-private-subject"}` {
			t.Fatal("independently rotated journal key lost its payload", err)
		}
	}
	challenge, err := newRecoveryJournalChallenge()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	head, err := signRecoveryJournalHead(private, record.SigningKey, record.Envelope.Instance, 3, previous, challenge, now)
	if err != nil || verifyRecoveryJournalHead(public, record.SigningKey, record.Envelope.Instance, challenge, 0, recoveryJournalRootHash, head, now) != nil {
		t.Fatal("fresh external head could not attest the full chain", err)
	}
}

func TestRecoveryJournalProtocolRejectsRecordTamperingGapsAndReplay(t *testing.T) {
	record, private, _ := recoveryJournalTestRecord(t)
	public := private.Public().(ed25519.PublicKey)
	for name, mutate := range map[string]func(*recoveryJournalRecord){
		"version":           func(r *recoveryJournalRecord) { r.Envelope.Version++ },
		"instance":          func(r *recoveryJournalRecord) { r.Envelope.Instance = strings.Repeat("5", 32) },
		"event":             func(r *recoveryJournalRecord) { r.Envelope.EventID = strings.Repeat("6", 32) },
		"encryption key":    func(r *recoveryJournalRecord) { r.Envelope.KeyID = strings.Repeat("7", 32) },
		"kind":              func(r *recoveryJournalRecord) { r.Envelope.Kind = "retention_floor" },
		"ciphertext":        func(r *recoveryJournalRecord) { r.Envelope.Ciphertext[0] ^= 1 },
		"sequence":          func(r *recoveryJournalRecord) { r.Sequence = 2 },
		"previous":          func(r *recoveryJournalRecord) { r.Previous = strings.Repeat("a", 64) },
		"signing key":       func(r *recoveryJournalRecord) { r.SigningKey = strings.Repeat("8", 32) },
		"signature":         func(r *recoveryJournalRecord) { r.Signature[0] ^= 1 },
		"missing signature": func(r *recoveryJournalRecord) { r.Signature = nil },
	} {
		t.Run(name, func(t *testing.T) {
			changed := record
			changed.Envelope.Ciphertext, changed.Signature = bytes.Clone(record.Envelope.Ciphertext), bytes.Clone(record.Signature)
			mutate(&changed)
			if _, err := verifyRecoveryJournalRecord(public, record.SigningKey, record.Envelope.Instance, 1, recoveryJournalRootHash, changed); err == nil {
				t.Fatal("altered record was accepted")
			}
		})
	}
	for _, next := range []uint64{0, 2, 3, math.MaxUint64} {
		if _, err := verifyRecoveryJournalRecord(public, record.SigningKey, record.Envelope.Instance, next, recoveryJournalRootHash, record); err == nil {
			t.Fatal("duplicate, missing or overflowing sequence was accepted", next)
		}
	}
	for _, invalid := range []ed25519.PublicKey{nil, make([]byte, 31), make([]byte, 33), make([]byte, 32)} {
		if _, err := verifyRecoveryJournalRecord(invalid, record.SigningKey, record.Envelope.Instance, 1, recoveryJournalRootHash, record); err == nil {
			t.Fatal("invalid verifier key was accepted")
		}
	}
	for _, invalid := range []ed25519.PrivateKey{nil, make([]byte, 63), make([]byte, 64), make([]byte, 65)} {
		if _, err := signRecoveryJournalRecord(invalid, record); err == nil {
			t.Fatal("malformed private key produced an appendable record")
		}
	}
}

func TestRecoveryJournalProtocolCiphertextBindsScopeAndBounds(t *testing.T) {
	record, _, master := recoveryJournalTestRecord(t)
	for _, mutate := range []func(*recoveryJournalEnvelope){
		func(e *recoveryJournalEnvelope) { e.Instance = strings.Repeat("5", 32) },
		func(e *recoveryJournalEnvelope) { e.EventID = strings.Repeat("6", 32) },
		func(e *recoveryJournalEnvelope) { e.KeyID = strings.Repeat("7", 32) },
		func(e *recoveryJournalEnvelope) { e.Kind = "revoke_identity" },
		func(e *recoveryJournalEnvelope) { e.Ciphertext = e.Ciphertext[:28] },
		func(e *recoveryJournalEnvelope) { e.Ciphertext = make([]byte, recoveryJournalPayloadLimit+29) },
	} {
		event := record.Envelope
		mutate(&event)
		if plain, err := openRecoveryJournalEvent(master, event); err == nil || len(plain) != 0 {
			t.Fatal("ciphertext opened outside its authenticated context")
		}
	}
	for _, badMaster := range [][]byte{nil, make([]byte, 31), bytes.Repeat([]byte{24}, 32), make([]byte, 33)} {
		if _, err := openRecoveryJournalEvent(badMaster, record.Envelope); err == nil {
			t.Fatal("incorrect journal decryption key was accepted")
		}
	}
	for _, payload := range [][]byte{nil, {}, make([]byte, recoveryJournalPayloadLimit+1)} {
		if _, err := sealRecoveryJournalEvent(master, recoveryJournalTestEvent(), payload); err == nil {
			t.Fatal("invalid payload size was encrypted")
		}
	}
	maximum := bytes.Repeat([]byte{19}, recoveryJournalPayloadLimit)
	event, err := sealRecoveryJournalEvent(master, recoveryJournalTestEvent(), maximum)
	if err != nil || len(event.Ciphertext) != len(maximum)+28 {
		t.Fatal("maximum payload or randomized nonce framing changed", err)
	}
	plain, err := openRecoveryJournalEvent(master, event)
	if err != nil || !bytes.Equal(plain, maximum) {
		t.Fatal("maximum bounded payload did not round trip", err)
	}
}

func TestRecoveryJournalProtocolFreshHeadRejectsReplayRollbackAndRetiredSigner(t *testing.T) {
	record, private, _ := recoveryJournalTestRecord(t)
	public := private.Public().(ed25519.PublicKey)
	hash, err := verifyRecoveryJournalRecord(public, record.SigningKey, record.Envelope.Instance, 1, recoveryJournalRootHash, record)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := newRecoveryJournalChallenge()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	head, err := signRecoveryJournalHead(private, record.SigningKey, record.Envelope.Instance, 1, hash, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, current := range []time.Time{now.Add(-2 * time.Second), now, now.Add(4 * time.Second)} {
		if err := verifyRecoveryJournalHead(public, record.SigningKey, record.Envelope.Instance, challenge, 1, hash, head, current); err != nil {
			t.Fatal("current authenticated head was refused", err)
		}
	}
	for _, current := range []time.Time{now.Add(-3 * time.Second), now.Add(5 * time.Second), now.Add(24 * time.Hour)} {
		if err := verifyRecoveryJournalHead(public, record.SigningKey, record.Envelope.Instance, challenge, 1, hash, head, current); err == nil {
			t.Fatal("future or expired head was accepted")
		}
	}
	for name, mutate := range map[string]func(*recoveryJournalHead){
		"version":            func(h *recoveryJournalHead) { h.Version++ },
		"instance":           func(h *recoveryJournalHead) { h.Instance = strings.Repeat("5", 32) },
		"challenge":          func(h *recoveryJournalHead) { h.Challenge = strings.Repeat("a", 64) },
		"rollback":           func(h *recoveryJournalHead) { h.Sequence, h.Hash = 0, recoveryJournalRootHash },
		"same sequence fork": func(h *recoveryJournalHead) { h.Hash = strings.Repeat("b", 64) },
		"lifetime":           func(h *recoveryJournalHead) { h.Expires++ },
		"issuer clock":       func(h *recoveryJournalHead) { h.Issued-- },
		"signer":             func(h *recoveryJournalHead) { h.SigningKey = strings.Repeat("6", 32) },
		"missing signature":  func(h *recoveryJournalHead) { h.Signature = nil },
		"altered signature":  func(h *recoveryJournalHead) { h.Signature[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := head
			changed.Signature = bytes.Clone(head.Signature)
			mutate(&changed)
			if err := verifyRecoveryJournalHead(public, record.SigningKey, record.Envelope.Instance, challenge, 1, hash, changed, now); err == nil {
				t.Fatal("altered head was accepted")
			}
		})
	}
	otherChallenge, err := newRecoveryJournalChallenge()
	if err != nil || otherChallenge == challenge {
		t.Fatal("request challenge was reused", err)
	}
	if err := verifyRecoveryJournalHead(public, record.SigningKey, record.Envelope.Instance, otherChallenge, 1, hash, head, now); err == nil {
		t.Fatal("a captured authentic head answered a new challenge")
	}
	if err := verifyRecoveryJournalHead(public, record.SigningKey, record.Envelope.Instance, challenge, 2, strings.Repeat("a", 64), head, now); err == nil {
		t.Fatal("external head rolled back a newer known checkpoint")
	}
	if err := verifyRecoveryJournalHead(public, strings.Repeat("7", 32), record.Envelope.Instance, challenge, 0, recoveryJournalRootHash, head, now); err == nil {
		t.Fatal("a retired signer supplied the current authority head")
	}
	empty, err := signRecoveryJournalHead(private, record.SigningKey, record.Envelope.Instance, 0, recoveryJournalRootHash, challenge, now)
	if err != nil || verifyRecoveryJournalHead(public, record.SigningKey, record.Envelope.Instance, challenge, 0, recoveryJournalRootHash, empty, now) != nil {
		t.Fatal("fresh empty journal was not represented explicitly", err)
	}
}

func TestRecoveryJournalProtocolWireRejectsAmbiguityAndOversizedInput(t *testing.T) {
	record, _, _ := recoveryJournalTestRecord(t)
	wire, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	for name, invalid := range map[string][]byte{
		"duplicate sequence":       append(bytes.Clone(wire[:len(wire)-1]), []byte(`,"sequence":1}`)...),
		"duplicate version":        bytes.Replace(wire, []byte(`"v":1`), []byte(`"v":1,"v":1`), 1),
		"unknown field":            append(bytes.Clone(wire[:len(wire)-1]), []byte(`,"unexpected":true}`)...),
		"fractional sequence":      bytes.Replace(wire, []byte(`"sequence":1`), []byte(`"sequence":1.0`), 1),
		"negative sequence":        bytes.Replace(wire, []byte(`"sequence":1`), []byte(`"sequence":-1`), 1),
		"trailing object":          append(bytes.Clone(wire), []byte(`{}`)...),
		"noncanonical whitespace":  append([]byte{' '}, wire...),
		"string instead of object": []byte(`"synthetic-image-instead-of-record"`),
		"array instead of object":  []byte(`[]`),
		"truncated":                wire[:len(wire)-1],
		"oversized":                bytes.Repeat([]byte{' '}, recoveryJournalWireLimit+1),
	} {
		t.Run(name, func(t *testing.T) {
			var decoded recoveryJournalRecord
			if err := decodeRecoveryJournalJSON(invalid, &decoded); err == nil {
				t.Fatal("ambiguous or malformed journal wire was accepted")
			}
		})
	}
	var decoded recoveryJournalRecord
	if err := decodeRecoveryJournalJSON(wire, &decoded); err != nil {
		t.Fatal("canonical protocol wire was refused", err)
	}
}
