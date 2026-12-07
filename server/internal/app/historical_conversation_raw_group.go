package app

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"time"
)

func historicalConversationRawGroupRoot(now time.Time, root []byte, scope historicalArtifactContext) ([]byte, error) {
	if len(root) != 32 || scope.Purpose != "request" || scope.Index != 0 || scope.limit(now) == 0 {
		return nil, errHistoricalArtifactEvidence
	}
	wire, err := json.Marshal(scope)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, root, nil, "milvago/history/conversation-raw-groups-root/v1\x00"+string(wire), 32)
}

func historicalConversationRawGroupTokens(root []byte, v historicalConversationRawGroup) (historicalConversationFactTokens, error) {
	if !historicalConversationRawGroupValid(v) {
		return historicalConversationFactTokens{}, errHistoricalArtifactEvidence
	}
	return historicalConversationRawGroupAddress(root, v.Scope, v.Key)
}

func historicalConversationRawGroupAddress(root []byte, scope historicalConversationScope, initial string) (historicalConversationFactTokens, error) {
	var tokens historicalConversationFactTokens
	validKey := historicalConversationKeyValid(initial)
	if len(root) != 32 || !scope.valid() || !validKey || !historicalQueryText(initial, conversationKeyMax) {
		return tokens, errHistoricalArtifactEvidence
	}
	v := struct {
		Scope historicalConversationScope
		Key   string
	}{scope, initial}
	for i, value := range []any{v.Scope, struct {
		Scope historicalConversationScope
		Key   string
	}{v.Scope, v.Key}} {
		wire, err := json.Marshal(value)
		if err != nil {
			return tokens, err
		}
		mac := hmac.New(sha256.New, root)
		domain := []string{"scope", "group"}[i]
		mac.Write([]byte(domain + "\x00"))
		mac.Write(wire)
		if i == 0 {
			mac.Sum(tokens.Scope[:0])
		} else {
			mac.Sum(tokens.Event[:0])
		}
	}
	return tokens, nil
}

func sealHistoricalConversationRawGroup(now time.Time, root []byte, job historicalArtifactContext, n uint32, v historicalConversationRawGroup) (historicalConversationFactTokens, []byte, error) {
	var empty historicalConversationFactTokens
	if n == 0 || job.limit(now) == 0 || job.Purpose != "request" || job.Index != 0 {
		return empty, nil, errHistoricalArtifactEvidence
	}
	tokens, err := historicalConversationRawGroupTokens(root, v)
	if err != nil || tokens.Scope != v.ScopeToken {
		return empty, nil, errHistoricalArtifactEvidence
	}
	aad, err := json.Marshal(historicalConversationFactContext{"conversation-raw-group/v1", job, tokens, n})
	if err != nil {
		return empty, nil, err
	}
	aead, err := historicalArtifactAEAD(root, aad)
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

func openHistoricalConversationRawGroup(now time.Time, root []byte, job historicalArtifactContext, tokens historicalConversationFactTokens, n uint32, cipher []byte) (historicalConversationRawGroup, error) {
	var v historicalConversationRawGroup
	if len(root) != 32 || n == 0 || job.limit(now) == 0 || job.Purpose != "request" || job.Index != 0 || len(cipher) < 29 || len(cipher) > historicalConversationFactLimit+28 {
		return v, errHistoricalArtifactEvidence
	}
	aad, err := json.Marshal(historicalConversationFactContext{"conversation-raw-group/v1", job, tokens, n})
	if err != nil {
		return v, err
	}
	aead, err := historicalArtifactAEAD(root, aad)
	if err != nil {
		return v, err
	}
	wire, err := aead.Open(nil, nil, cipher, aad)
	defer clear(wire)
	if err != nil {
		return v, errHistoricalArtifactEvidence
	}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || !historicalConversationRawGroupValid(v) {
		return historicalConversationRawGroup{}, errHistoricalArtifactEvidence
	}
	canonical, err := json.Marshal(v)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, wire) {
		return historicalConversationRawGroup{}, errHistoricalArtifactEvidence
	}
	exact, err := historicalConversationRawGroupTokens(root, v)
	if err != nil || exact.Scope != v.ScopeToken || !hmac.Equal(exact.Scope[:], tokens.Scope[:]) || !hmac.Equal(exact.Event[:], tokens.Event[:]) {
		return historicalConversationRawGroup{}, errHistoricalArtifactEvidence
	}
	return v, nil
}

func mergeHistoricalConversationRawGroup(a, b historicalConversationRawGroup) (historicalConversationRawGroup, error) {
	if !historicalConversationRawGroupValid(a) || !historicalConversationRawGroupValid(b) || a.Scope != b.Scope || a.ScopeToken != b.ScopeToken || a.Key != b.Key {
		return historicalConversationRawGroup{}, errHistoricalArtifactEvidence
	}
	if b.FirstAt.Before(a.FirstAt) {
		a.FirstAt = b.FirstAt
	}
	a.HasMessages = a.HasMessages || b.HasMessages
	return a, nil
}
