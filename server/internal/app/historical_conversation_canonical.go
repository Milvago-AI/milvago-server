package app

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"time"
)

func historicalConversationCanonicalCountsRoot(now time.Time, root []byte, job historicalArtifactContext) ([]byte, error) {
	if len(root) != 32 || job.Purpose != "request" || job.Index != 0 || job.limit(now) == 0 {
		return nil, errHistoricalArtifactEvidence
	}
	wire, err := json.Marshal(job)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, root, nil, "milvago/history/conversation-canonical-counts-root/v1\x00"+string(wire), 32)
}

func sealHistoricalConversationCanonicalCounts(now time.Time, root []byte, job historicalArtifactContext, q historicalQuery, n uint32, v historicalConversationCounts) (historicalConversationFactTokens, []byte, error) {
	var empty historicalConversationFactTokens
	if n == 0 || !historicalConversationFactScope(now, job, q) || !historicalConversationCountsValid(v, q) {
		return empty, nil, errHistoricalArtifactEvidence
	}
	tokens, err := historicalConversationCountsAddress(now, root, job, v)
	if err != nil {
		return empty, nil, err
	}
	key, err := historicalConversationCanonicalCountsRoot(now, root, job)
	if err != nil {
		return empty, nil, err
	}
	defer clear(key)
	aad, err := json.Marshal(historicalConversationFactContext{"conversation-canonical-counts/v1", job, tokens, n})
	if err != nil {
		return empty, nil, err
	}
	aead, err := historicalArtifactAEAD(key, aad)
	if err != nil {
		return empty, nil, err
	}
	wire, err := json.Marshal(v)
	defer clear(wire)
	if err != nil || len(wire) > historicalConversationFactLimit {
		return empty, nil, errHistoricalArtifactEvidence
	}
	return tokens, aead.Seal(nil, nil, wire, aad), nil
}

func openHistoricalConversationCanonicalCounts(now time.Time, root []byte, job historicalArtifactContext, q historicalQuery, tokens historicalConversationFactTokens, n uint32, cipher []byte) (historicalConversationCounts, error) {
	var empty historicalConversationCounts
	if n == 0 || !historicalConversationFactScope(now, job, q) || len(cipher) < 29 || len(cipher) > historicalConversationFactLimit+28 {
		return empty, errHistoricalArtifactEvidence
	}
	key, err := historicalConversationCanonicalCountsRoot(now, root, job)
	if err != nil {
		return empty, err
	}
	defer clear(key)
	aad, err := json.Marshal(historicalConversationFactContext{"conversation-canonical-counts/v1", job, tokens, n})
	if err != nil {
		return empty, err
	}
	aead, err := historicalArtifactAEAD(key, aad)
	if err != nil {
		return empty, err
	}
	wire, err := aead.Open(nil, nil, cipher, aad)
	defer clear(wire)
	if err != nil {
		return empty, errHistoricalArtifactEvidence
	}
	var v historicalConversationCounts
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || !historicalConversationCountsValid(v, q) {
		return empty, errHistoricalArtifactEvidence
	}
	canonical, err := json.Marshal(v)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, wire) {
		return empty, errHistoricalArtifactEvidence
	}
	exact, err := historicalConversationCountsAddress(now, root, job, v)
	if err != nil || exact != tokens {
		return empty, errHistoricalArtifactEvidence
	}
	return v, nil
}
