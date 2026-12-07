package app

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"io"
	"slices"
	"time"
)

const historicalInventoryNativePartLimit = 2048
const historicalInventoryNativeBatchLimit = discoveryObservationReadBatchSize * 100

type historicalInventoryNativeTokens struct {
	Group  [32]byte `json:"group"`
	Device [32]byte `json:"device"`
	Member [32]byte `json:"member"`
}

// A member is a positive observation, not a snapshot count. Neither another
// signature nor another report creates a new instance for the same entity.
type historicalInventoryNativeDelta struct {
	Application string    `json:"application"`
	Device      string    `json:"device"`
	Scope       string    `json:"scope"`
	Entity      string    `json:"entity"`
	States      uint8     `json:"states"`
	FirstAt     time.Time `json:"first_at"`
	LastAt      time.Time `json:"last_at"`
}

func validHistoricalInventoryNativeDelta(d historicalInventoryNativeDelta, q historicalQuery) bool {
	return discoveryID(d.Application) && historicalSourceUUID(d.Device) && discoveryID(d.Scope) && discoveryID(d.Entity) &&
		d.States > 0 && d.States < 16 && len(q.Filters.Providers) == 0 &&
		(len(q.Filters.Devices) == 0 || slices.Contains(q.Filters.Devices, d.Device)) &&
		d.FirstAt.Nanosecond()%1000 == 0 && d.LastAt.Nanosecond()%1000 == 0 &&
		!d.FirstAt.Before(q.From) && !d.LastAt.Before(d.FirstAt) && d.LastAt.Before(q.Until)
}

func historicalInventoryNativeAddresses(now time.Time, master []byte, scope historicalArtifactContext, d historicalInventoryNativeDelta) (historicalInventoryNativeTokens, error) {
	var out historicalInventoryNativeTokens
	if scope.Purpose != "request" || scope.Index != 0 || scope.limit(now) == 0 || len(master) != 32 ||
		!discoveryID(d.Application) || !historicalSourceUUID(d.Device) || !discoveryID(d.Scope) || !discoveryID(d.Entity) {
		return out, errHistoricalArtifactEvidence
	}
	wire, err := json.Marshal(scope)
	if err != nil {
		return out, errHistoricalArtifactEvidence
	}
	key, err := hkdf.Key(sha256.New, master, nil, "milvago/history/inventory-native-index/v1\x00"+string(wire), 32)
	if err != nil {
		return out, errHistoricalArtifactEvidence
	}
	defer clear(key)
	digest := func(domain, value string) [32]byte {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte(domain + "\x00" + value))
		var sum [32]byte
		_ = mac.Sum(sum[:0])
		return sum
	}
	member, err := json.Marshal([2]string{d.Scope, d.Entity})
	if err != nil {
		return out, errHistoricalArtifactEvidence
	}
	out.Group, out.Device, out.Member = digest("application", d.Application), digest("device", d.Device), digest("member", string(member))
	return out, nil
}

func historicalInventoryNativePartAAD(scope historicalArtifactContext, tokens historicalInventoryNativeTokens, checkpoint uint32) ([]byte, error) {
	return json.Marshal(struct {
		Purpose    string                          `json:"purpose"`
		Scope      historicalArtifactContext       `json:"scope"`
		Tokens     historicalInventoryNativeTokens `json:"tokens"`
		Checkpoint uint32                          `json:"checkpoint"`
	}{"inventory-native-part/v1", scope, tokens, checkpoint})
}

func sealHistoricalInventoryNativePart(now time.Time, master []byte, scope historicalArtifactContext, q historicalQuery, checkpoint uint32, d historicalInventoryNativeDelta) (historicalInventoryNativeTokens, []byte, error) {
	var empty historicalInventoryNativeTokens
	if checkpoint == 0 || !historicalInventoryWebPartScope(now, scope, q) || !validHistoricalInventoryNativeDelta(d, q) {
		return empty, nil, errHistoricalArtifactEvidence
	}
	tokens, err := historicalInventoryNativeAddresses(now, master, scope, d)
	if err != nil {
		return empty, nil, err
	}
	aad, err := historicalInventoryNativePartAAD(scope, tokens, checkpoint)
	if err != nil {
		return empty, nil, err
	}
	aead, err := historicalArtifactAEAD(master, aad)
	if err != nil {
		return empty, nil, err
	}
	d.FirstAt, d.LastAt = d.FirstAt.UTC(), d.LastAt.UTC()
	wire, err := json.Marshal(d)
	defer clear(wire)
	if err != nil || len(wire) == 0 || len(wire) > historicalInventoryNativePartLimit {
		return empty, nil, errHistoricalArtifactEvidence
	}
	return tokens, aead.Seal(nil, nil, wire, aad), nil
}

func openHistoricalInventoryNativePart(now time.Time, master []byte, scope historicalArtifactContext, q historicalQuery, tokens historicalInventoryNativeTokens, checkpoint uint32, ciphertext []byte) (historicalInventoryNativeDelta, error) {
	var empty historicalInventoryNativeDelta
	if checkpoint == 0 || !historicalInventoryWebPartScope(now, scope, q) || len(ciphertext) < 29 || len(ciphertext) > historicalInventoryNativePartLimit+28 {
		return empty, errHistoricalArtifactEvidence
	}
	aad, err := historicalInventoryNativePartAAD(scope, tokens, checkpoint)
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
	var d historicalInventoryNativeDelta
	decoder = json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&d) != nil || !validHistoricalInventoryNativeDelta(d, q) {
		return empty, errHistoricalArtifactEvidence
	}
	d.FirstAt, d.LastAt = d.FirstAt.UTC(), d.LastAt.UTC()
	canonical, err := json.Marshal(d)
	defer clear(canonical)
	if err != nil || !bytes.Equal(wire, canonical) {
		return empty, errHistoricalArtifactEvidence
	}
	exact, err := historicalInventoryNativeAddresses(now, master, scope, d)
	if err != nil || !hmac.Equal(exact.Group[:], tokens.Group[:]) || !hmac.Equal(exact.Device[:], tokens.Device[:]) || !hmac.Equal(exact.Member[:], tokens.Member[:]) {
		return empty, errHistoricalArtifactEvidence
	}
	return d, nil
}

func mergeHistoricalInventoryNativeParts(q historicalQuery, old, next historicalInventoryNativeDelta) (historicalInventoryNativeDelta, error) {
	if !validHistoricalInventoryNativeDelta(old, q) || !validHistoricalInventoryNativeDelta(next, q) || old.Application != next.Application || old.Device != next.Device || old.Scope != next.Scope || old.Entity != next.Entity {
		return historicalInventoryNativeDelta{}, errHistoricalArtifactEvidence
	}
	old.States |= next.States
	if next.FirstAt.Before(old.FirstAt) {
		old.FirstAt = next.FirstAt
	}
	if next.LastAt.After(old.LastAt) {
		old.LastAt = next.LastAt
	}
	return old, nil
}

func historicalInventoryNativeDeltas(q historicalQuery, records []discoveryObservationRecord) ([]historicalInventoryNativeDelta, error) {
	if len(records) > discoveryObservationReadBatchSize {
		return nil, errHistoricalArtifactEvidence
	}
	var deltas []historicalInventoryNativeDelta
	for _, record := range records {
		if len(record.Report.Result.Identifications) > 100 || record.At.Unix() != record.Report.ObservedAt {
			return nil, errHistoricalArtifactEvidence
		}
		for _, match := range record.Report.Result.Identifications {
			var state uint8
			switch match.State {
			case "executed":
				state = 1
			case "indication":
				state = 2
			case "installed":
				state = 4
			case "interface_recognized":
				state = 8
			default:
				return nil, errHistoricalArtifactEvidence
			}
			d := historicalInventoryNativeDelta{Application: match.ApplicationID, Device: record.Device, Scope: record.Report.Scope, Entity: match.EntityID, States: state, FirstAt: record.At, LastAt: record.At}
			if !validHistoricalInventoryNativeDelta(d, q) {
				return nil, errHistoricalArtifactEvidence
			}
			deltas = append(deltas, d)
		}
	}
	return deltas, nil
}
