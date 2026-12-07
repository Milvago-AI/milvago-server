package app

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"io"
	"math"
	"slices"
	"time"
)

const historicalInventoryWebPartLimit = 2048

type historicalInventoryPartTokens struct {
	Group  [32]byte `json:"group"`
	Device [32]byte `json:"device"`
}

type historicalInventoryWebPartContext struct {
	Purpose    string                    `json:"purpose"`
	Scope      historicalArtifactContext `json:"scope"`
	Group      []byte                    `json:"group"`
	Device     []byte                    `json:"device"`
	Checkpoint uint32                    `json:"checkpoint"`
}

func historicalInventoryWebPartScope(now time.Time, scope historicalArtifactContext, q historicalQuery) bool {
	return scope.Purpose == "request" && scope.Index == 0 && scope.limit(now) > 0 &&
		historicalInventoryWebScope(q) && q.validate(now) == nil
}

func validHistoricalInventoryWebDelta(delta historicalInventoryWebDelta, q historicalQuery) bool {
	return historicalQueryText(delta.Provider, 253) && historicalSourceUUID(delta.Device) &&
		(len(q.Filters.Providers) == 0 || slices.Contains(q.Filters.Providers, delta.Provider)) &&
		(len(q.Filters.Devices) == 0 || slices.Contains(q.Filters.Devices, delta.Device)) &&
		delta.Visits > 0 && delta.Blocked >= 0 && delta.Blocked <= delta.Visits &&
		delta.FirstAt.Nanosecond()%1000 == 0 && delta.LastAt.Nanosecond()%1000 == 0 &&
		!delta.FirstAt.Before(q.From) && !delta.LastAt.Before(delta.FirstAt) && delta.LastAt.Before(q.Until)
}

// Index addresses are opaque to the database and separate across accepted jobs.
// The device address can later be reused for exact distinct sets within a job.
func historicalInventoryWebTokens(now time.Time, master []byte, scope historicalArtifactContext, provider, device string) (historicalInventoryPartTokens, error) {
	var tokens historicalInventoryPartTokens
	if scope.Purpose != "request" || scope.Index != 0 || scope.limit(now) == 0 || len(master) != 32 ||
		!historicalQueryText(provider, 253) || !historicalSourceUUID(device) {
		return tokens, errHistoricalArtifactEvidence
	}
	wire, err := json.Marshal(scope)
	if err != nil {
		return tokens, errHistoricalArtifactEvidence
	}
	key, err := hkdf.Key(sha256.New, master, nil, "milvago/history/inventory-index/v1\x00"+string(wire), 32)
	if err != nil {
		return tokens, errHistoricalArtifactEvidence
	}
	defer clear(key)
	digest := func(domain, value string) [32]byte {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte(domain + "\x00" + value))
		var out [32]byte
		_ = mac.Sum(out[:0])
		return out
	}
	tokens.Group = digest("platform", provider)
	tokens.Device = digest("device", device)
	return tokens, nil
}

func historicalInventoryWebPartAAD(scope historicalArtifactContext, tokens historicalInventoryPartTokens, checkpoint uint32) ([]byte, error) {
	return json.Marshal(historicalInventoryWebPartContext{Purpose: "inventory-web-part/v1", Scope: scope,
		Group: tokens.Group[:], Device: tokens.Device[:], Checkpoint: checkpoint})
}

func sealHistoricalInventoryWebPart(now time.Time, master []byte, scope historicalArtifactContext, q historicalQuery, checkpoint uint32, delta historicalInventoryWebDelta) (historicalInventoryPartTokens, []byte, error) {
	var empty historicalInventoryPartTokens
	if checkpoint == 0 || !historicalInventoryWebPartScope(now, scope, q) || !validHistoricalInventoryWebDelta(delta, q) {
		return empty, nil, errHistoricalArtifactEvidence
	}
	tokens, err := historicalInventoryWebTokens(now, master, scope, delta.Provider, delta.Device)
	if err != nil {
		return empty, nil, err
	}
	aad, err := historicalInventoryWebPartAAD(scope, tokens, checkpoint)
	if err != nil {
		return empty, nil, err
	}
	aead, err := historicalArtifactAEAD(master, aad)
	if err != nil {
		return empty, nil, err
	}
	delta.FirstAt, delta.LastAt = delta.FirstAt.UTC(), delta.LastAt.UTC()
	wire, err := json.Marshal(delta)
	defer clear(wire)
	if err != nil || len(wire) == 0 || len(wire) > historicalInventoryWebPartLimit {
		return empty, nil, errHistoricalArtifactEvidence
	}
	return tokens, aead.Seal(nil, nil, wire, aad), nil
}

func openHistoricalInventoryWebPart(now time.Time, master []byte, scope historicalArtifactContext, q historicalQuery, tokens historicalInventoryPartTokens, checkpoint uint32, ciphertext []byte) (historicalInventoryWebDelta, error) {
	var empty historicalInventoryWebDelta
	if checkpoint == 0 || !historicalInventoryWebPartScope(now, scope, q) ||
		len(ciphertext) < 29 || len(ciphertext) > historicalInventoryWebPartLimit+28 {
		return empty, errHistoricalArtifactEvidence
	}
	aad, err := historicalInventoryWebPartAAD(scope, tokens, checkpoint)
	if err != nil {
		return empty, err
	}
	aead, err := historicalArtifactAEAD(master, aad)
	if err != nil {
		return empty, err
	}
	wire, err := aead.Open(nil, nil, ciphertext, aad)
	defer clear(wire)
	if err != nil {
		return empty, errHistoricalArtifactEvidence
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.UseNumber()
	remaining := 64
	if scanHistoricalJSON(decoder, 0, &remaining) != nil {
		return empty, errHistoricalArtifactEvidence
	}
	if _, err = decoder.Token(); err != io.EOF {
		return empty, errHistoricalArtifactEvidence
	}
	var delta historicalInventoryWebDelta
	decoder = json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&delta) != nil || !validHistoricalInventoryWebDelta(delta, q) {
		return empty, errHistoricalArtifactEvidence
	}
	delta.FirstAt, delta.LastAt = delta.FirstAt.UTC(), delta.LastAt.UTC()
	canonical, err := json.Marshal(delta)
	defer clear(canonical)
	if err != nil || !bytes.Equal(wire, canonical) {
		return empty, errHistoricalArtifactEvidence
	}
	exact, err := historicalInventoryWebTokens(now, master, scope, delta.Provider, delta.Device)
	if err != nil || !hmac.Equal(exact.Group[:], tokens.Group[:]) || !hmac.Equal(exact.Device[:], tokens.Device[:]) {
		return empty, errHistoricalArtifactEvidence
	}
	return delta, nil
}

func mergeHistoricalInventoryWebParts(q historicalQuery, old, next historicalInventoryWebDelta) (historicalInventoryWebDelta, error) {
	if !validHistoricalInventoryWebDelta(old, q) || !validHistoricalInventoryWebDelta(next, q) ||
		old.Provider != next.Provider || old.Device != next.Device || old.Visits > math.MaxInt64-next.Visits {
		return historicalInventoryWebDelta{}, errHistoricalArtifactEvidence
	}
	old.Visits += next.Visits
	old.Blocked += next.Blocked // Bounded by each visit count, so this sum also fits.
	if next.FirstAt.Before(old.FirstAt) {
		old.FirstAt = next.FirstAt
	}
	if next.LastAt.After(old.LastAt) {
		old.LastAt = next.LastAt
	}
	return old, nil
}
