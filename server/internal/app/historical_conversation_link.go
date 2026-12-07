package app

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"time"
)

// Links contain grouping metadata only. Their index and encryption domains are
// distinct from both selected events and the retained context that produced them.
type historicalConversationLink struct {
	Scope          historicalConversationScope `json:"scope"`
	Correlation    string                      `json:"correlation"`
	Conversation   string                      `json:"conversation"`
	PositivePrompt bool                        `json:"positive_prompt"`
}

func (v historicalConversationLink) valid() bool {
	return v.Scope.valid() && historicalQueryText(v.Correlation, 200) &&
		(v.Conversation == "" || historicalQueryText(v.Conversation, 200))
}

func historicalConversationLinkRoot(now time.Time, root []byte, scope historicalArtifactContext) ([]byte, error) {
	if len(root) != 32 || scope.Purpose != "request" || scope.Index != 0 || scope.limit(now) == 0 {
		return nil, errHistoricalArtifactEvidence
	}
	wire, err := json.Marshal(scope)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, root, nil, "milvago/history/conversation-links-root/v1\x00"+string(wire), 32)
}

func historicalConversationLinkTokens(root []byte, v historicalConversationLink) (historicalConversationFactTokens, error) {
	var tokens historicalConversationFactTokens
	if len(root) != 32 || !v.valid() {
		return tokens, errHistoricalArtifactEvidence
	}
	for i, value := range []any{v.Scope, struct {
		Scope       historicalConversationScope
		Correlation string
	}{v.Scope, v.Correlation}} {
		wire, err := json.Marshal(value)
		if err != nil {
			return tokens, err
		}
		mac := hmac.New(sha256.New, root)
		domain := []string{"scope", "correlation"}[i]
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

func sealHistoricalConversationLink(now time.Time, root []byte, job historicalArtifactContext, n uint32, v historicalConversationLink) (historicalConversationFactTokens, []byte, error) {
	var empty historicalConversationFactTokens
	if n == 0 || job.limit(now) == 0 || job.Purpose != "request" || job.Index != 0 {
		return empty, nil, errHistoricalArtifactEvidence
	}
	tokens, err := historicalConversationLinkTokens(root, v)
	if err != nil {
		return empty, nil, err
	}
	aad, err := json.Marshal(historicalConversationFactContext{"conversation-correlation/v1", job, tokens, n})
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

func openHistoricalConversationLink(now time.Time, root []byte, job historicalArtifactContext, tokens historicalConversationFactTokens, n uint32, cipher []byte) (historicalConversationLink, error) {
	var v historicalConversationLink
	if len(root) != 32 || n == 0 || job.limit(now) == 0 || job.Purpose != "request" || job.Index != 0 || len(cipher) < 29 || len(cipher) > historicalConversationFactLimit+28 {
		return v, errHistoricalArtifactEvidence
	}
	aad, err := json.Marshal(historicalConversationFactContext{"conversation-correlation/v1", job, tokens, n})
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
	if d.Decode(&v) != nil || !v.valid() {
		return historicalConversationLink{}, errHistoricalArtifactEvidence
	}
	canonical, err := json.Marshal(v)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, wire) {
		return historicalConversationLink{}, errHistoricalArtifactEvidence
	}
	exact, err := historicalConversationLinkTokens(root, v)
	if err != nil || !hmac.Equal(exact.Scope[:], tokens.Scope[:]) || !hmac.Equal(exact.Event[:], tokens.Event[:]) {
		return historicalConversationLink{}, errHistoricalArtifactEvidence
	}
	return v, nil
}

func mergeHistoricalConversationLink(a, b historicalConversationLink) (historicalConversationLink, error) {
	if !a.valid() || !b.valid() || a.Scope != b.Scope || a.Correlation != b.Correlation {
		return historicalConversationLink{}, errHistoricalArtifactEvidence
	}
	// Go's UTF-8 byte ordering matches the explicit C collation used by grouping.
	if b.Conversation != "" && (a.Conversation == "" || b.Conversation < a.Conversation) {
		a.Conversation = b.Conversation
	}
	a.PositivePrompt = a.PositivePrompt || b.PositivePrompt
	return a, nil
}
