package app

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"
)

const historicalKeyLimit = 32

type historicalKeyRing struct {
	mu     sync.RWMutex
	active string
	keys   map[string][]byte
}

// Retain decryption roots until every still-live artifact which references them
// has expired. Missing keys fail closed; rotation never silently rewrites a job.
func loadHistoricalKeyRing(forbidden ...[]byte) (*historicalKeyRing, error) {
	path := os.Getenv("HISTORICAL_ENCRYPTION_KEYS_FILE")
	if path == "" {
		return nil, errHistoricalArtifactEvidence
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 2 || info.Size() > 8192 {
		return nil, errHistoricalArtifactEvidence
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errHistoricalArtifactEvidence
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, errHistoricalArtifactEvidence
	}
	wire, err := io.ReadAll(io.LimitReader(file, 8193))
	defer clear(wire)
	if err != nil || len(wire) < 2 || len(wire) > 8192 {
		return nil, errHistoricalArtifactEvidence
	}
	scanner := json.NewDecoder(bytes.NewReader(wire))
	scanner.UseNumber()
	remaining := 2048
	if scanHistoricalJSON(scanner, 0, &remaining) != nil {
		return nil, errHistoricalArtifactEvidence
	}
	if _, err = scanner.Token(); err != io.EOF {
		return nil, errHistoricalArtifactEvidence
	}
	var encoded struct {
		Active string            `json:"active"`
		Keys   map[string]string `json:"keys"`
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&encoded) != nil || !historicalArtifactHex(encoded.Active, 32) || len(encoded.Keys) < 1 || len(encoded.Keys) > historicalKeyLimit {
		return nil, errHistoricalArtifactEvidence
	}
	ring := &historicalKeyRing{active: encoded.Active, keys: make(map[string][]byte, len(encoded.Keys))}
	success := false
	defer func() {
		if !success {
			ring.close()
		}
	}()
	for id, value := range encoded.Keys {
		if !historicalArtifactHex(id, 32) || !historicalArtifactHex(value, 64) {
			return nil, errHistoricalArtifactEvidence
		}
		key, err := hex.DecodeString(value)
		if err != nil {
			return nil, errHistoricalArtifactEvidence
		}
		for _, other := range forbidden {
			if subtle.ConstantTimeCompare(key, other) == 1 {
				clear(key)
				return nil, errHistoricalArtifactEvidence
			}
		}
		for _, other := range ring.keys {
			if subtle.ConstantTimeCompare(key, other) == 1 {
				clear(key)
				return nil, errHistoricalArtifactEvidence
			}
		}
		ring.keys[id] = key
	}
	if len(ring.keys[ring.active]) != 32 {
		return nil, errHistoricalArtifactEvidence
	}
	success = true
	return ring, nil
}

func (ring *historicalKeyRing) close() {
	if ring == nil {
		return
	}
	ring.mu.Lock()
	defer ring.mu.Unlock()
	for id, key := range ring.keys {
		clear(key)
		delete(ring.keys, id)
	}
	ring.keys = nil
	ring.active = ""
}

func (ring *historicalKeyRing) seal(now time.Time, scope historicalArtifactContext, plaintext []byte) ([]byte, error) {
	if ring == nil {
		return nil, errHistoricalArtifactEvidence
	}
	ring.mu.RLock()
	defer ring.mu.RUnlock()
	if scope.KeyID != ring.active || len(ring.keys[ring.active]) != 32 {
		return nil, errHistoricalArtifactEvidence
	}
	return sealHistoricalArtifact(now, ring.keys[ring.active], scope, plaintext)
}

func (ring *historicalKeyRing) open(now time.Time, current historicalArtifactContext, ciphertext []byte) ([]byte, error) {
	if ring == nil {
		return nil, errHistoricalArtifactEvidence
	}
	ring.mu.RLock()
	defer ring.mu.RUnlock()
	if len(ring.keys[current.KeyID]) != 32 {
		return nil, errHistoricalArtifactEvidence
	}
	return openHistoricalArtifact(now, ring.keys[current.KeyID], current, ciphertext)
}

func (ring *historicalKeyRing) currentKeyID() string {
	if ring == nil {
		return ""
	}
	ring.mu.RLock()
	defer ring.mu.RUnlock()
	return ring.active
}
