package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"time"
)

const recoveryJournalConditionalProofLimit = 2048

type recoveryJournalConditionalRequest struct {
	Event     recoveryJournalEnvelope `json:"event"`
	Challenge string                  `json:"challenge"`
}

type recoveryJournalConditionalOutcome struct {
	Record    *recoveryJournalRecord               `json:"record,omitempty"`
	Rejection *recoveryJournalConditionalRejection `json:"rejection,omitempty"`
}

// This proof can only name a proposal whose exact predecessor is permanently
// past. An absent proposal with a future predecessor is still undecided.
type recoveryJournalConditionalRejection struct {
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

type recoveryJournalDecisionRejected struct {
	proof recoveryJournalConditionalRejection
}

func (*recoveryJournalDecisionRejected) Error() string {
	return "conditional journal decision was not accepted"
}
func (*recoveryJournalDecisionRejected) Unwrap() error { return errRecoveryJournalHeadChanged }

func recoveryJournalConditionalEnvelopeHash(event recoveryJournalEnvelope) (string, error) {
	if !event.valid() || event.ExpectedHash == "" {
		return "", errRecoveryJournalEvidence
	}
	wire, err := json.Marshal(event)
	if err != nil {
		return "", errRecoveryJournalEvidence
	}
	digest := sha256.Sum256(append([]byte("milvago/recovery/conditional-envelope/v1\x00"), wire...))
	return hex.EncodeToString(digest[:]), nil
}

func (proof recoveryJournalConditionalRejection) bound(event recoveryJournalEnvelope, signingKey, instance, challenge string) bool {
	digest, err := recoveryJournalConditionalEnvelopeHash(event)
	return err == nil && proof.Version == recoveryJournalVersion && recoveryJournalHex(signingKey, 32) && proof.SigningKey == signingKey &&
		recoveryJournalHex(instance, 32) && proof.Instance == instance && event.Instance == instance && proof.EventID == event.EventID && proof.EnvelopeHash == digest &&
		proof.ExpectedSequence == event.ExpectedSequence && proof.ExpectedHash == event.ExpectedHash && recoveryJournalCheckpoint(proof.Sequence, proof.Hash) &&
		proof.Sequence >= event.ExpectedSequence && !event.follows(proof.Sequence, proof.Hash) &&
		recoveryJournalHex(challenge, 64) && challenge != recoveryJournalRootHash && proof.Challenge == challenge &&
		proof.Issued > 0 && proof.Issued <= math.MaxInt64-recoveryJournalHeadSeconds && proof.Expires == proof.Issued+recoveryJournalHeadSeconds
}

func signRecoveryJournalConditionalRejection(key ed25519.PrivateKey, signingKey string, event recoveryJournalEnvelope, sequence uint64, hash, challenge string, now time.Time) (recoveryJournalConditionalRejection, error) {
	digest, err := recoveryJournalConditionalEnvelopeHash(event)
	if err != nil || !validRecoveryJournalSigningKey(key) {
		return recoveryJournalConditionalRejection{}, errRecoveryJournalEvidence
	}
	issued := now.Unix()
	if issued < 1 || issued > math.MaxInt64-recoveryJournalHeadSeconds {
		return recoveryJournalConditionalRejection{}, errRecoveryJournalEvidence
	}
	proof := recoveryJournalConditionalRejection{Version: recoveryJournalVersion, Instance: event.Instance, EventID: event.EventID, EnvelopeHash: digest,
		SigningKey: signingKey, ExpectedSequence: event.ExpectedSequence, ExpectedHash: event.ExpectedHash, Sequence: sequence, Hash: hash, Challenge: challenge,
		Issued: issued, Expires: issued + recoveryJournalHeadSeconds}
	if !proof.bound(event, signingKey, event.Instance, challenge) {
		return recoveryJournalConditionalRejection{}, errRecoveryJournalEvidence
	}
	wire, err := json.Marshal(proof)
	if err != nil || len(wire) > recoveryJournalConditionalProofLimit {
		return recoveryJournalConditionalRejection{}, errRecoveryJournalEvidence
	}
	proof.Signature = ed25519.Sign(key, append([]byte("milvago/recovery/conditional-rejection/v1\x00"), wire...))
	return proof, nil
}

func verifyRecoveryJournalConditionalRejection(key ed25519.PublicKey, signingKey, instance, challenge string, event recoveryJournalEnvelope, proof recoveryJournalConditionalRejection, now time.Time) error {
	if len(key) != ed25519.PublicKeySize || len(proof.Signature) != ed25519.SignatureSize || !proof.bound(event, signingKey, instance, challenge) {
		return errRecoveryJournalEvidence
	}
	current := now.Unix()
	if current < proof.Issued-2 || current >= proof.Expires {
		return errRecoveryJournalEvidence
	}
	unsigned := proof
	unsigned.Signature = nil
	wire, err := json.Marshal(unsigned)
	if err != nil || len(wire) > recoveryJournalConditionalProofLimit || !ed25519.Verify(key, append([]byte("milvago/recovery/conditional-rejection/v1\x00"), wire...), proof.Signature) {
		return errRecoveryJournalEvidence
	}
	return nil
}

func (store *recoveryJournalStore) appendDecision(ctx context.Context, event recoveryJournalEnvelope, challenge string) (recoveryJournalRecord, error) {
	if !recoveryJournalHex(challenge, 64) || challenge == recoveryJournalRootHash || event.ExpectedHash == "" {
		return recoveryJournalRecord{}, errRecoveryJournalEvidence
	}
	return store.appendCandidate(ctx, event, challenge)
}

// A receipt is historical acceptance, not permission to apply a grant. A returned
// proof is an authenticated permanent refusal of exactly these bytes. Missing,
// unsigned or transport-only responses leave the original decision unresolved.
// The eventual local disposition must verify and persist this proof atomically
// before releasing its pending-authority fence.
func (client *recoveryJournalClient) resolveConditional(ctx context.Context, event recoveryJournalEnvelope) (recoveryJournalRecord, []byte, error) {
	if client == nil || client.http == nil || !event.valid() || event.Instance != client.instance || event.ExpectedHash == "" {
		return recoveryJournalRecord{}, nil, errRecoveryJournalEvidence
	}
	challenge, err := newRecoveryJournalChallenge()
	if err != nil {
		return recoveryJournalRecord{}, nil, errRecoveryJournalEvidence
	}
	var outcome recoveryJournalConditionalOutcome
	if err = client.request(ctx, "/v1/conditional-decision", recoveryJournalConditionalRequest{event, challenge}, &outcome, recoveryJournalWireLimit); err != nil {
		return recoveryJournalRecord{}, nil, errRecoveryJournalEvidence
	}
	if (outcome.Record == nil) == (outcome.Rejection == nil) {
		return recoveryJournalRecord{}, nil, errRecoveryJournalEvidence
	}
	if record := outcome.Record; record != nil {
		if _, err = verifyRecoveryJournalRecord(client.publicKeys[record.SigningKey], record.SigningKey, client.instance, record.Sequence, record.Previous, *record); err != nil {
			return recoveryJournalRecord{}, nil, errRecoveryJournalEvidence
		}
		wanted, _ := json.Marshal(event)
		actual, _ := json.Marshal(record.Envelope)
		if !bytes.Equal(wanted, actual) {
			return recoveryJournalRecord{}, nil, errRecoveryJournalEvidence
		}
		return *record, nil, nil
	}
	proof := *outcome.Rejection
	if err = verifyRecoveryJournalConditionalRejection(client.publicKeys[client.signingKey], client.signingKey, client.instance, challenge, event, proof, time.Now()); err != nil {
		return recoveryJournalRecord{}, nil, errRecoveryJournalEvidence
	}
	wire, err := json.Marshal(proof)
	if err != nil || len(wire) > recoveryJournalConditionalProofLimit {
		return recoveryJournalRecord{}, nil, errRecoveryJournalEvidence
	}
	return recoveryJournalRecord{}, wire, nil
}
