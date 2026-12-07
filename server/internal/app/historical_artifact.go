package app

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const historicalArtifactLifetime = 24 * time.Hour

var errHistoricalArtifactEvidence = errors.New("historical artifact is unavailable or has incompatible authority")

// Load this context from the authorized job and current policy, never from a
// download parameter. Authentication and a fresh authority comparison remain
// mandatory even when an artifact decrypts successfully.
type historicalArtifactContext struct {
	Version       int    `json:"v"`
	Organization  string `json:"organization"`
	Actor         string `json:"actor"`
	Job           string `json:"job"`
	KeyID         string `json:"key"`
	Purpose       string `json:"purpose"`
	Index         uint32 `json:"index"`
	Authority     string `json:"authority"`
	ExpiresMicros int64  `json:"expires_us"`
}

func historicalArtifactUUID(value string) bool {
	return len(value) == 36 && value == strings.ToLower(value) && uuidPattern.MatchString(value)
}

func historicalArtifactHex(value string, length int) bool {
	if len(value) != length || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func (scope historicalArtifactContext) limit(now time.Time) int {
	now = now.UTC()
	if scope.Version != 1 || !historicalArtifactUUID(scope.Organization) || !historicalArtifactUUID(scope.Actor) || !historicalArtifactUUID(scope.Job) ||
		!historicalArtifactHex(scope.KeyID, 32) || !historicalArtifactHex(scope.Authority, 64) ||
		now.Year() < 1970 || now.Year() > 9999 || scope.ExpiresMicros <= now.UnixMicro() || scope.ExpiresMicros > 253402300799999999 ||
		scope.ExpiresMicros-now.UnixMicro() > historicalArtifactLifetime.Microseconds() {
		return 0
	}
	switch scope.Purpose {
	case "request":
		if scope.Index != 0 {
			return 0
		}
		return historicalRequestLimit
	case "cursor":
		return 8 * 1024
	case "result":
		if scope.Index > 65535 {
			return 0
		}
		return 1024 * 1024
	default:
		return 0
	}
}

func historicalArtifactAEAD(master, aad []byte) (cipher.AEAD, error) {
	if len(master) != 32 {
		return nil, errHistoricalArtifactEvidence
	}
	// History uses dedicated key material supplied by its process configuration.
	// The full immutable context also separates keys between pages and purposes.
	key, err := hkdf.Key(sha256.New, master, nil, "milvago/history/artifact-key/v1\x00"+string(aad), 32)
	if err != nil {
		return nil, errHistoricalArtifactEvidence
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errHistoricalArtifactEvidence
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, errHistoricalArtifactEvidence
	}
	return aead, nil
}

func sealHistoricalArtifact(now time.Time, master []byte, scope historicalArtifactContext, plaintext []byte) ([]byte, error) {
	limit := scope.limit(now)
	if limit == 0 || len(plaintext) == 0 || len(plaintext) > limit {
		return nil, errHistoricalArtifactEvidence
	}
	aad, err := json.Marshal(scope)
	if err != nil {
		return nil, errHistoricalArtifactEvidence
	}
	aead, err := historicalArtifactAEAD(master, aad)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nil, plaintext, aad), nil
}

func openHistoricalArtifact(now time.Time, master []byte, current historicalArtifactContext, ciphertext []byte) ([]byte, error) {
	limit := current.limit(now)
	// Standard AES-GCM's random-nonce form carries12 nonce bytes and16 tag bytes.
	// Reject oversized inputs before constructing keys or allocating plaintext.
	if limit == 0 || len(ciphertext) < 29 || len(ciphertext) > limit+28 {
		return nil, errHistoricalArtifactEvidence
	}
	aad, err := json.Marshal(current)
	if err != nil {
		return nil, errHistoricalArtifactEvidence
	}
	aead, err := historicalArtifactAEAD(master, aad)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, nil, ciphertext, aad)
	if err != nil {
		clear(plaintext)
		return nil, errHistoricalArtifactEvidence
	}
	// The caller owns and clears plaintext after use; Go/HTTP buffers do not offer
	// an absolute guarantee that every temporary copy can be erased from memory.
	return plaintext, nil
}
