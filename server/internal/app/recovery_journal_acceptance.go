package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"time"
)

const recoveryJournalAcceptanceLimit = 2112
const recoveryJournalAcceptanceDomain = "milvago/recovery/accepted-proof/v1\x00"

type recoveryJournalAcceptanceRequest struct {
	Version      int    `json:"v"`
	Instance     string `json:"instance"`
	EventID      string `json:"event"`
	EnvelopeHash string `json:"envelope_hash"`
	Sequence     uint64 `json:"sequence"`
	Hash         string `json:"record_hash"`
	Challenge    string `json:"challenge"`
}

// Acceptance of one immutable record is deliberately distinct from a current
// head, an actor's authorization and the identity reconciliation needed at boot.
type recoveryJournalAcceptanceProof struct {
	Request    recoveryJournalAcceptanceRequest `json:"accepted"`
	SigningKey string                           `json:"signing_key"`
	Issued     int64                            `json:"issued"`
	Expires    int64                            `json:"expires"`
	Signature  []byte                           `json:"signature,omitempty"`
}

func (request recoveryJournalAcceptanceRequest) valid() bool {
	return request.Version == recoveryJournalVersion && recoveryJournalHex(request.Instance, 32) && recoveryJournalHex(request.EventID, 32) &&
		recoveryJournalHex(request.EnvelopeHash, 64) && request.EnvelopeHash != recoveryJournalRootHash && request.Sequence > 0 && request.Sequence <= math.MaxInt64 &&
		recoveryJournalHex(request.Hash, 64) && request.Hash != recoveryJournalRootHash && recoveryJournalHex(request.Challenge, 64) && request.Challenge != recoveryJournalRootHash
}

func recoveryJournalAcceptedEnvelopeHash(event recoveryJournalEnvelope) (string, error) {
	if !event.valid() {
		return "", errRecoveryJournalEvidence
	}
	wire, err := json.Marshal(event)
	if err != nil || len(wire) > recoveryJournalWireLimit {
		return "", errRecoveryJournalEvidence
	}
	hash := sha256.Sum256(wire)
	return hex.EncodeToString(hash[:]), nil
}

func signRecoveryJournalAcceptance(key ed25519.PrivateKey, signingKey string, request recoveryJournalAcceptanceRequest, now time.Time) (recoveryJournalAcceptanceProof, error) {
	issued := now.Unix()
	if !request.valid() || !validRecoveryJournalSigningKey(key) || !recoveryJournalHex(signingKey, 32) || issued < 1 || issued > math.MaxInt64-recoveryJournalHeadSeconds {
		return recoveryJournalAcceptanceProof{}, errRecoveryJournalEvidence
	}
	proof := recoveryJournalAcceptanceProof{Request: request, SigningKey: signingKey, Issued: issued, Expires: issued + recoveryJournalHeadSeconds}
	wire, err := json.Marshal(proof)
	if err != nil || len(wire) > recoveryJournalAcceptanceLimit-ed25519.SignatureSize*2 {
		return recoveryJournalAcceptanceProof{}, errRecoveryJournalEvidence
	}
	proof.Signature = ed25519.Sign(key, append([]byte(recoveryJournalAcceptanceDomain), wire...))
	return proof, nil
}

func verifyRecoveryJournalAcceptance(key ed25519.PublicKey, signingKey string, request recoveryJournalAcceptanceRequest, proof recoveryJournalAcceptanceProof, now time.Time) error {
	if !request.valid() || proof.Request != request || !recoveryJournalHex(signingKey, 32) || proof.SigningKey != signingKey || len(key) != ed25519.PublicKeySize || len(proof.Signature) != ed25519.SignatureSize ||
		proof.Issued < 1 || proof.Issued > math.MaxInt64-recoveryJournalHeadSeconds || proof.Expires != proof.Issued+recoveryJournalHeadSeconds || now.Unix() < proof.Issued-2 || now.Unix() >= proof.Expires {
		return errRecoveryJournalEvidence
	}
	unsigned := proof
	unsigned.Signature = nil
	wire, err := json.Marshal(unsigned)
	if err != nil || len(wire) > recoveryJournalAcceptanceLimit-ed25519.SignatureSize*2 || !ed25519.Verify(key, append([]byte(recoveryJournalAcceptanceDomain), wire...), proof.Signature) {
		return errRecoveryJournalEvidence
	}
	return nil
}

func (store *recoveryJournalStore) acceptedProof(ctx context.Context, request recoveryJournalAcceptanceRequest) (recoveryJournalAcceptanceProof, error) {
	if store == nil || !request.valid() || request.Instance != store.instance {
		return recoveryJournalAcceptanceProof{}, errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := store.begin(ctx)
	if err != nil {
		return recoveryJournalAcceptanceProof{}, err
	}
	defer rollbackReadmodelWork(tx)
	var wire, hash []byte
	var sequence uint64
	// No row-lock privilege is granted to the journal service. The validated
	// catalog and append-only role make a committed record immutable.
	err = tx.QueryRow(ctx, `SELECT sequence,CASE WHEN octet_length(record) BETWEEN 2 AND 65536 THEN record END,
 CASE WHEN octet_length(record_hash)=32 THEN record_hash END FROM ONLY public.recovery_journal_records WHERE instance=$1 AND event_id=$2`, store.instance, request.EventID).Scan(&sequence, &wire, &hash)
	if err != nil {
		return recoveryJournalAcceptanceProof{}, errRecoveryJournalEvidence
	}
	record, digest, err := store.checkedRecord(wire, hash, sequence)
	if err != nil || sequence != request.Sequence || digest != request.Hash || record.Envelope.EventID != request.EventID {
		return recoveryJournalAcceptanceProof{}, errRecoveryJournalEvidence
	}
	envelopeHash, err := recoveryJournalAcceptedEnvelopeHash(record.Envelope)
	if err != nil || envelopeHash != request.EnvelopeHash {
		return recoveryJournalAcceptanceProof{}, errRecoveryJournalEvidence
	}
	if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
		return recoveryJournalAcceptanceProof{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return recoveryJournalAcceptanceProof{}, err
	}
	// Signing follows a durable primary commit, including when the record was
	// originally accepted under a retired, still trusted historical key.
	return signRecoveryJournalAcceptance(store.privateKey, store.signingKey, request, time.Now())
}

func (client *recoveryJournalClient) acceptedProof(ctx context.Context, record recoveryJournalRecord, digest string) (recoveryJournalAcceptanceProof, error) {
	if client == nil || client.http == nil {
		return recoveryJournalAcceptanceProof{}, errRecoveryJournalEvidence
	}
	actual, err := verifyRecoveryJournalRecord(client.publicKeys[record.SigningKey], record.SigningKey, client.instance, record.Sequence, record.Previous, record)
	if err != nil || actual != digest {
		return recoveryJournalAcceptanceProof{}, errRecoveryJournalEvidence
	}
	envelopeHash, err := recoveryJournalAcceptedEnvelopeHash(record.Envelope)
	if err != nil {
		return recoveryJournalAcceptanceProof{}, err
	}
	challenge, err := newRecoveryJournalChallenge()
	if err != nil {
		return recoveryJournalAcceptanceProof{}, err
	}
	request := recoveryJournalAcceptanceRequest{recoveryJournalVersion, client.instance, record.Envelope.EventID, envelopeHash, record.Sequence, digest, challenge}
	var proof recoveryJournalAcceptanceProof
	if err = client.request(ctx, "/v1/accepted-proof", request, &proof, recoveryJournalAcceptanceLimit); err != nil {
		return recoveryJournalAcceptanceProof{}, err
	}
	if err = verifyRecoveryJournalAcceptance(client.publicKeys[client.signingKey], client.signingKey, request, proof, time.Now()); err != nil {
		return recoveryJournalAcceptanceProof{}, err
	}
	return proof, nil
}
