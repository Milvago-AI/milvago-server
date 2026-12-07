package app

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"time"
)

const (
	recoveryJournalVersion      = 1
	recoveryJournalPayloadLimit = 32 * 1024
	recoveryJournalWireLimit    = 64 * 1024
	recoveryJournalHeadSeconds  = 5
	recoveryJournalKeyLimit     = 256
	recoveryJournalRootHash     = "0000000000000000000000000000000000000000000000000000000000000000"
)

var errRecoveryJournalEvidence = errors.New("invalid recovery journal evidence")

// Recovery facts are separate from application backups and content
// encryption. Their service holds the signing key; only the instance holds the
// independent decryption keys. This protocol alone is not a restore authority.
type recoveryJournalEnvelope struct {
	Version          int    `json:"v"`
	Instance         string `json:"instance"`
	EventID          string `json:"event"`
	KeyID            string `json:"key"`
	Kind             string `json:"kind"`
	ExpectedSequence uint64 `json:"expected_sequence,omitempty"`
	ExpectedHash     string `json:"expected_hash,omitempty"`
	Ciphertext       []byte `json:"ciphertext"`
}

type recoveryJournalRecord struct {
	Envelope   recoveryJournalEnvelope `json:"envelope"`
	SigningKey string                  `json:"signing_key"`
	Sequence   uint64                  `json:"sequence"`
	Previous   string                  `json:"previous"`
	Signature  []byte                  `json:"signature,omitempty"`
}

type recoveryJournalHead struct {
	Version         int    `json:"v"`
	Instance        string `json:"instance"`
	SigningKey      string `json:"signing_key"`
	Sequence        uint64 `json:"sequence"`
	Hash            string `json:"hash"`
	ProfileSequence uint64 `json:"profile_sequence,omitempty"`
	ProfileHash     string `json:"profile_hash,omitempty"`
	GenesisSequence uint64 `json:"genesis_sequence,omitempty"`
	GenesisHash     string `json:"genesis_hash,omitempty"`
	Challenge       string `json:"challenge"`
	Issued          int64  `json:"issued"`
	Expires         int64  `json:"expires"`
	Signature       []byte `json:"signature,omitempty"`
}

func recoveryJournalHex(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (event recoveryJournalEnvelope) metadata() ([]byte, error) {
	if event.Version != recoveryJournalVersion || !recoveryJournalHex(event.Instance, 32) || !recoveryJournalHex(event.EventID, 32) || !recoveryJournalHex(event.KeyID, 32) {
		return nil, errRecoveryJournalEvidence
	}
	switch event.Kind {
	case "erase_subject", "retention_floor", "revoke_identity", "admission_floor", "receipt_cutover":
	case "human_graph_chunk":
		if event.ExpectedHash != "" || event.ExpectedSequence != 0 {
			return nil, errRecoveryJournalEvidence
		}
	case "human_genesis", "human_change":
		if event.ExpectedHash == "" || event.ExpectedSequence == 0 {
			return nil, errRecoveryJournalEvidence
		}
	case "membership_profile":
		if event.ExpectedHash == "" {
			return nil, errRecoveryJournalEvidence
		}
	default:
		return nil, errRecoveryJournalEvidence
	}
	if event.ExpectedHash == "" {
		if event.ExpectedSequence != 0 {
			return nil, errRecoveryJournalEvidence
		}
	} else if !recoveryJournalCheckpoint(event.ExpectedSequence, event.ExpectedHash) {
		return nil, errRecoveryJournalEvidence
	}
	return json.Marshal(struct {
		Version          int    `json:"v"`
		Instance         string `json:"instance"`
		EventID          string `json:"event"`
		KeyID            string `json:"key"`
		Kind             string `json:"kind"`
		ExpectedSequence uint64 `json:"expected_sequence,omitempty"`
		ExpectedHash     string `json:"expected_hash,omitempty"`
	}{event.Version, event.Instance, event.EventID, event.KeyID, event.Kind, event.ExpectedSequence, event.ExpectedHash})
}

// Omitted expectations retain the legacy wire format. A conditional envelope
// can only occupy the position immediately after its authenticated predecessor.
func (event recoveryJournalEnvelope) follows(sequence uint64, previous string) bool {
	return event.ExpectedHash == "" || event.ExpectedSequence == sequence && event.ExpectedHash == previous
}

func recoveryJournalCipher(master []byte, event recoveryJournalEnvelope) (cipher.AEAD, []byte, error) {
	aad, err := event.metadata()
	if err != nil || len(master) != 32 {
		return nil, nil, errRecoveryJournalEvidence
	}
	salt, err := hex.DecodeString(event.EventID)
	if err != nil {
		return nil, nil, errRecoveryJournalEvidence
	}
	key, err := hkdf.Key(sha256.New, master, salt, "milvago/recovery/encryption/v1\x00"+string(aad), 32)
	if err != nil {
		return nil, nil, errRecoveryJournalEvidence
	}
	block, err := aes.NewCipher(key)
	clear(key)
	if err != nil {
		return nil, nil, errRecoveryJournalEvidence
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, nil, errRecoveryJournalEvidence
	}
	return aead, aad, nil
}

func sealRecoveryJournalEvent(master []byte, event recoveryJournalEnvelope, plaintext []byte) (recoveryJournalEnvelope, error) {
	if len(plaintext) < 1 || len(plaintext) > recoveryJournalPayloadLimit {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	aead, aad, err := recoveryJournalCipher(master, event)
	if err != nil {
		return recoveryJournalEnvelope{}, err
	}
	event.Ciphertext = aead.Seal(nil, nil, plaintext, aad)
	return event, nil
}

// The replay controller must verify the record chain before opening its payload.
func openRecoveryJournalEvent(master []byte, event recoveryJournalEnvelope) ([]byte, error) {
	if !event.valid() {
		return nil, errRecoveryJournalEvidence
	}
	aead, aad, err := recoveryJournalCipher(master, event)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, nil, event.Ciphertext, aad)
	if err != nil || len(plaintext) < 1 || len(plaintext) > recoveryJournalPayloadLimit {
		clear(plaintext)
		return nil, errRecoveryJournalEvidence
	}
	return plaintext, nil
}

func (event recoveryJournalEnvelope) valid() bool {
	_, err := event.metadata()
	return err == nil && len(event.Ciphertext) >= 29 && len(event.Ciphertext) <= recoveryJournalPayloadLimit+28
}

func recoveryJournalCheckpoint(sequence uint64, hash string) bool {
	return sequence <= math.MaxInt64 && recoveryJournalHex(hash, 64) && (sequence == 0) == (hash == recoveryJournalRootHash)
}

func validRecoveryJournalSigningKey(key ed25519.PrivateKey) bool {
	return len(key) == ed25519.PrivateKeySize && bytes.Equal(ed25519.NewKeyFromSeed(key[:ed25519.SeedSize]), key)
}

func signRecoveryJournalRecord(key ed25519.PrivateKey, record recoveryJournalRecord) (recoveryJournalRecord, error) {
	if !validRecoveryJournalSigningKey(key) || !record.Envelope.valid() || !recoveryJournalHex(record.SigningKey, 32) || record.Sequence < 1 || !recoveryJournalCheckpoint(record.Sequence-1, record.Previous) {
		return recoveryJournalRecord{}, errRecoveryJournalEvidence
	}
	if record.Sequence > math.MaxInt64 || !record.Envelope.follows(record.Sequence-1, record.Previous) {
		return recoveryJournalRecord{}, errRecoveryJournalEvidence
	}
	record.Envelope.Ciphertext = bytes.Clone(record.Envelope.Ciphertext)
	record.Signature = nil
	message, err := json.Marshal(record)
	if err != nil {
		return recoveryJournalRecord{}, errRecoveryJournalEvidence
	}
	record.Signature = ed25519.Sign(key, append([]byte("milvago/recovery/record/v1\x00"), message...))
	return record, nil
}

func verifyRecoveryJournalRecord(key ed25519.PublicKey, signingKey, instance string, sequence uint64, previous string, record recoveryJournalRecord) (string, error) {
	if len(key) != ed25519.PublicKeySize || len(record.Signature) != ed25519.SignatureSize || !record.Envelope.valid() || !recoveryJournalHex(instance, 32) ||
		!recoveryJournalHex(signingKey, 32) || record.SigningKey != signingKey || record.Envelope.Instance != instance || sequence < 1 || sequence > math.MaxInt64 || record.Sequence != sequence || record.Previous != previous || !recoveryJournalCheckpoint(sequence-1, previous) || !record.Envelope.follows(sequence-1, previous) {
		return "", errRecoveryJournalEvidence
	}
	unsigned := record
	unsigned.Signature = nil
	message, err := json.Marshal(unsigned)
	if err != nil || !ed25519.Verify(key, append([]byte("milvago/recovery/record/v1\x00"), message...), record.Signature) {
		return "", errRecoveryJournalEvidence
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return "", errRecoveryJournalEvidence
	}
	digest := sha256.Sum256(append([]byte("milvago/recovery/hash/v1\x00"), encoded...))
	return hex.EncodeToString(digest[:]), nil
}

func newRecoveryJournalChallenge() (string, error) {
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return "", errRecoveryJournalEvidence
	}
	return hex.EncodeToString(challenge[:]), nil
}

func signRecoveryJournalHead(key ed25519.PrivateKey, signingKey, instance string, sequence uint64, hash, challenge string, now time.Time) (recoveryJournalHead, error) {
	return signRecoveryJournalHeadWithProfile(key, signingKey, instance, sequence, hash, challenge, now, recoveryJournalReplayCursor{})
}

func recoveryJournalProfileCheckpoint(sequence uint64, hash string, through uint64, throughHash string) bool {
	if sequence == 0 {
		return hash == ""
	}
	return sequence <= through && recoveryJournalCheckpoint(sequence, hash) && (sequence != through || hash == throughHash)
}

func signRecoveryJournalHeadWithProfile(key ed25519.PrivateKey, signingKey, instance string, sequence uint64, hash, challenge string, now time.Time, profile recoveryJournalReplayCursor) (recoveryJournalHead, error) {
	return signRecoveryJournalHeadWithGenesis(key, signingKey, instance, sequence, hash, challenge, now, profile, recoveryJournalReplayCursor{})
}

func signRecoveryJournalHeadWithGenesis(key ed25519.PrivateKey, signingKey, instance string, sequence uint64, hash, challenge string, now time.Time, profile, genesis recoveryJournalReplayCursor) (recoveryJournalHead, error) {
	issued := now.Unix()
	if !validRecoveryJournalSigningKey(key) || !recoveryJournalHex(signingKey, 32) || !recoveryJournalHex(instance, 32) || !recoveryJournalCheckpoint(sequence, hash) ||
		!recoveryJournalHex(challenge, 64) || challenge == recoveryJournalRootHash || issued < 1 || issued > math.MaxInt64-recoveryJournalHeadSeconds || !recoveryJournalProfileCheckpoint(profile.Sequence, profile.Hash, sequence, hash) || !recoveryJournalGenesisCheckpoint(profile, genesis, sequence, hash) {
		return recoveryJournalHead{}, errRecoveryJournalEvidence
	}
	head := recoveryJournalHead{Version: recoveryJournalVersion, SigningKey: signingKey, Instance: instance, Sequence: sequence, Hash: hash,
		ProfileSequence: profile.Sequence, ProfileHash: profile.Hash, GenesisSequence: genesis.Sequence, GenesisHash: genesis.Hash, Challenge: challenge, Issued: issued, Expires: issued + recoveryJournalHeadSeconds}
	message, err := json.Marshal(head)
	if err != nil {
		return recoveryJournalHead{}, errRecoveryJournalEvidence
	}
	head.Signature = ed25519.Sign(key, append([]byte("milvago/recovery/head/v1\x00"), message...))
	return head, nil
}

// A backup's checkpoint is only a lower bound. A newly generated challenge
// requires the external service to attest its current head before replay begins.
func verifyRecoveryJournalHead(key ed25519.PublicKey, signingKey, instance, challenge string, minimum uint64, pinnedHash string, head recoveryJournalHead, now time.Time) error {
	if len(key) != ed25519.PublicKeySize || len(head.Signature) != ed25519.SignatureSize || head.Version != recoveryJournalVersion ||
		!recoveryJournalHex(signingKey, 32) || head.SigningKey != signingKey || !recoveryJournalHex(instance, 32) || head.Instance != instance || !recoveryJournalHex(challenge, 64) || challenge == recoveryJournalRootHash || head.Challenge != challenge ||
		!recoveryJournalCheckpoint(minimum, pinnedHash) || !recoveryJournalCheckpoint(head.Sequence, head.Hash) || head.Sequence < minimum ||
		(head.Sequence == minimum && head.Hash != pinnedHash) || head.Issued < 1 || head.Issued > math.MaxInt64-recoveryJournalHeadSeconds ||
		head.Expires != head.Issued+recoveryJournalHeadSeconds || !recoveryJournalProfileCheckpoint(head.ProfileSequence, head.ProfileHash, head.Sequence, head.Hash) || !recoveryJournalGenesisCheckpoint(recoveryJournalReplayCursor{Sequence: head.ProfileSequence, Hash: head.ProfileHash}, recoveryJournalReplayCursor{Sequence: head.GenesisSequence, Hash: head.GenesisHash}, head.Sequence, head.Hash) {
		return errRecoveryJournalEvidence
	}
	current := now.Unix()
	if current < head.Issued-2 || current >= head.Expires {
		return errRecoveryJournalEvidence
	}
	unsigned := head
	unsigned.Signature = nil
	message, err := json.Marshal(unsigned)
	if err != nil || !ed25519.Verify(key, append([]byte("milvago/recovery/head/v1\x00"), message...), head.Signature) {
		return errRecoveryJournalEvidence
	}
	return nil
}

// The wire format has one canonical representation: duplicate/unknown fields,
// alternate numbers, trailing data and oversized inputs are never ambiguous.
func decodeRecoveryJournalJSON(wire []byte, target any) error {
	if len(wire) < 2 || len(wire) > recoveryJournalWireLimit {
		return errRecoveryJournalEvidence
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return errRecoveryJournalEvidence
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errRecoveryJournalEvidence
	}
	canonical, err := json.Marshal(target)
	if err != nil || !bytes.Equal(wire, canonical) {
		return errRecoveryJournalEvidence
	}
	return nil
}
