package app

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"io"
	"time"
)

const historicalConversationFactLimit = 16384

type historicalConversationFactTokens struct{ Scope, Event [32]byte }
type historicalConversationFactContext struct {
	Purpose    string                           `json:"purpose"`
	Job        historicalArtifactContext        `json:"job"`
	Tokens     historicalConversationFactTokens `json:"tokens"`
	Checkpoint uint32                           `json:"checkpoint"`
}

func historicalConversationFactScope(now time.Time, scope historicalArtifactContext, q historicalQuery) bool {
	return scope.Purpose == "request" && scope.Index == 0 && scope.limit(now) > 0 && q.Family == "conversations" && q.validate(now) == nil
}

func historicalConversationTokens(now time.Time, root []byte, scope historicalArtifactContext, f historicalConversationFact) (historicalConversationFactTokens, error) {
	return historicalConversationIdentityTokens(now, root, scope, historicalConversationScope{f.Device, f.Source, f.Tool, f.Provider}, historicalEventLocator{ID: f.ID, Device: f.Device, At: f.At})
}

func historicalConversationIdentityTokens(now time.Time, root []byte, scope historicalArtifactContext, groupScope historicalConversationScope, locator historicalEventLocator) (historicalConversationFactTokens, error) {
	var empty historicalConversationFactTokens
	if len(root) != 32 || scope.Purpose != "request" || scope.Index != 0 || scope.limit(now) == 0 {
		return empty, errHistoricalArtifactEvidence
	}
	context, err := json.Marshal(scope)
	if err != nil {
		return empty, err
	}
	key, err := hkdf.Key(sha256.New, root, nil, "milvago/history/conversation-source-index/v1\x00"+string(context), 32)
	if err != nil {
		return empty, err
	}
	defer clear(key)
	digest := func(domain string, value any) ([32]byte, error) {
		var token [32]byte
		wire, e := json.Marshal(value)
		if e != nil {
			return token, e
		}
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(domain + "\x00"))
		mac.Write(wire)
		mac.Sum(token[:0])
		return token, nil
	}
	group, e := digest("scope", groupScope)
	if e != nil {
		return empty, e
	}
	locator.At = locator.At.UTC()
	event, e := digest("event", locator)
	if e != nil {
		return empty, e
	}
	return historicalConversationFactTokens{Scope: group, Event: event}, nil
}

func historicalConversationFactAAD(scope historicalArtifactContext, tokens historicalConversationFactTokens, checkpoint uint32) ([]byte, error) {
	return json.Marshal(historicalConversationFactContext{"conversation-source-fact/v1", scope, tokens, checkpoint})
}

func sealHistoricalConversationFact(now time.Time, root []byte, scope historicalArtifactContext, q historicalQuery, checkpoint uint32, f historicalConversationFact) (historicalConversationFactTokens, []byte, error) {
	var empty historicalConversationFactTokens
	if checkpoint == 0 || !historicalConversationFactScope(now, scope, q) || !historicalConversationFactValid(f, q) {
		return empty, nil, errHistoricalArtifactEvidence
	}
	f.At = f.At.UTC()
	tokens, err := historicalConversationTokens(now, root, scope, f)
	if err != nil {
		return empty, nil, err
	}
	aad, err := historicalConversationFactAAD(scope, tokens, checkpoint)
	if err != nil {
		return empty, nil, err
	}
	aead, err := historicalArtifactAEAD(root, aad)
	if err != nil {
		return empty, nil, err
	}
	wire, err := json.Marshal(f)
	defer clear(wire)
	if err != nil || len(wire) == 0 || len(wire) > historicalConversationFactLimit {
		return empty, nil, errHistoricalArtifactEvidence
	}
	return tokens, aead.Seal(nil, nil, wire, aad), nil
}

func openHistoricalConversationFact(now time.Time, root []byte, scope historicalArtifactContext, q historicalQuery, tokens historicalConversationFactTokens, checkpoint uint32, ciphertext []byte) (historicalConversationFact, error) {
	var empty historicalConversationFact
	if checkpoint == 0 || !historicalConversationFactScope(now, scope, q) || len(ciphertext) < 29 || len(ciphertext) > historicalConversationFactLimit+28 {
		return empty, errHistoricalArtifactEvidence
	}
	aad, err := historicalConversationFactAAD(scope, tokens, checkpoint)
	if err != nil {
		return empty, err
	}
	aead, err := historicalArtifactAEAD(root, aad)
	if err != nil {
		return empty, err
	}
	wire, err := aead.Open(nil, nil, ciphertext, aad)
	defer clear(wire)
	if err != nil {
		return empty, errHistoricalArtifactEvidence
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	remaining := 128
	if scanHistoricalJSON(decoder, 0, &remaining) != nil {
		return empty, errHistoricalArtifactEvidence
	}
	if _, err = decoder.Token(); err != io.EOF {
		return empty, errHistoricalArtifactEvidence
	}
	var f historicalConversationFact
	decoder = json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&f) != nil || !historicalConversationFactValid(f, q) {
		return empty, errHistoricalArtifactEvidence
	}
	f.At = f.At.UTC()
	canonical, err := json.Marshal(f)
	defer clear(canonical)
	if err != nil || !bytes.Equal(wire, canonical) {
		return empty, errHistoricalArtifactEvidence
	}
	exact, err := historicalConversationTokens(now, root, scope, f)
	if err != nil || !hmac.Equal(exact.Scope[:], tokens.Scope[:]) || !hmac.Equal(exact.Event[:], tokens.Event[:]) {
		return empty, errHistoricalArtifactEvidence
	}
	return f, nil
}
