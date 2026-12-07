package app

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"time"
)

// One marker per selected event, regardless of the number of DLP policies.
// Expired markers remain decryptable for bounded cleanup/revalidation; they do
// not authorize a positive public DLP count after Until.
type historicalConversationDLPEvent struct {
	Scope   historicalConversationScope            `json:"scope"`
	Event   historicalEventLocator                 `json:"event"`
	Key     string                                 `json:"key"`
	Until   time.Time                              `json:"until"`
	Counted bool                                   `json:"counted"`
	Trace   *historicalConversationDLPTraceLocator `json:"trace,omitempty"`
}

// The first retained decision in the accepted snapshot is distinct from the
// maximum expiry used to count an event once across any number of policies.
type historicalConversationDLPTraceLocator struct {
	ID    string    `json:"id"`
	At    time.Time `json:"at"`
	Until time.Time `json:"until"`
}

func historicalConversationTraceValid(v historicalConversationDLPTraceLocator, eventAt, maximum time.Time) bool {
	return historicalSourceUUID(v.ID) && v.At.Year() >= 1970 && v.At.Year() <= 9999 && v.At.Nanosecond()%1000 == 0 && v.Until.Year() >= 1970 && v.Until.Year() <= 9999 && v.Until.Nanosecond()%1000 == 0 && v.Until.After(eventAt) && !v.Until.After(maximum)
}

func historicalConversationTraceBefore(a, b historicalConversationDLPTraceLocator) bool {
	return a.At.Before(b.At) || a.At.Equal(b.At) && a.ID < b.ID
}

func historicalConversationDLPEventValid(v historicalConversationDLPEvent, q historicalQuery) bool {
	key := historicalConversationKeyValid(v.Key)
	return q.Family == "conversations" && v.Scope.valid() && historicalQueryText(v.Key, conversationKeyMax) && key && v.Event.Device == v.Scope.Device && historicalSourceUUID(v.Event.ID) && !v.Event.At.Before(q.From) && v.Event.At.Before(q.Until) && v.Event.At.Nanosecond()%1000 == 0 && v.Until.Year() >= 1970 && v.Until.Year() <= 9999 && v.Until.Nanosecond()%1000 == 0 && v.Until.After(v.Event.At) && (v.Trace == nil || historicalConversationTraceValid(*v.Trace, v.Event.At, v.Until))
}

func historicalConversationDLPEventRoot(now time.Time, root []byte, job historicalArtifactContext) ([]byte, error) {
	if len(root) != 32 || job.Purpose != "request" || job.Index != 0 || job.limit(now) == 0 {
		return nil, errHistoricalArtifactEvidence
	}
	wire, err := json.Marshal(job)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, root, nil, "milvago/history/conversation-dlp-events-root/v1\x00"+string(wire), 32)
}

func sealHistoricalConversationDLPEvent(now time.Time, root []byte, job historicalArtifactContext, q historicalQuery, n uint32, v historicalConversationDLPEvent) (historicalConversationFactTokens, []byte, error) {
	var empty historicalConversationFactTokens
	if n == 0 || !historicalConversationFactScope(now, job, q) || !historicalConversationDLPEventValid(v, q) {
		return empty, nil, errHistoricalArtifactEvidence
	}
	v.Event.At = v.Event.At.UTC()
	v.Until = v.Until.UTC()
	if v.Trace != nil {
		copy := *v.Trace
		copy.At, copy.Until = copy.At.UTC(), copy.Until.UTC()
		v.Trace = &copy
	}
	tokens, err := historicalConversationIdentityTokens(now, root, job, v.Scope, v.Event)
	if err != nil {
		return empty, nil, err
	}
	key, err := historicalConversationDLPEventRoot(now, root, job)
	if err != nil {
		return empty, nil, err
	}
	defer clear(key)
	aad, err := json.Marshal(historicalConversationFactContext{"conversation-dlp-event/v1", job, tokens, n})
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

func openHistoricalConversationDLPEvent(now time.Time, root []byte, job historicalArtifactContext, q historicalQuery, tokens historicalConversationFactTokens, n uint32, cipher []byte) (historicalConversationDLPEvent, error) {
	var empty historicalConversationDLPEvent
	if n == 0 || !historicalConversationFactScope(now, job, q) || len(cipher) < 29 || len(cipher) > historicalConversationFactLimit+28 {
		return empty, errHistoricalArtifactEvidence
	}
	key, err := historicalConversationDLPEventRoot(now, root, job)
	if err != nil {
		return empty, err
	}
	defer clear(key)
	aad, err := json.Marshal(historicalConversationFactContext{"conversation-dlp-event/v1", job, tokens, n})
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
	var v historicalConversationDLPEvent
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || !historicalConversationDLPEventValid(v, q) {
		return empty, errHistoricalArtifactEvidence
	}
	v.Event.At = v.Event.At.UTC()
	v.Until = v.Until.UTC()
	if v.Trace != nil {
		copy := *v.Trace
		copy.At, copy.Until = copy.At.UTC(), copy.Until.UTC()
		v.Trace = &copy
	}
	canonical, err := json.Marshal(v)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, wire) {
		return empty, errHistoricalArtifactEvidence
	}
	exact, err := historicalConversationIdentityTokens(now, root, job, v.Scope, v.Event)
	if err != nil || exact != tokens {
		return empty, errHistoricalArtifactEvidence
	}
	return v, nil
}

func mergeHistoricalConversationDLPEvent(a, b historicalConversationDLPEvent, q historicalQuery) (historicalConversationDLPEvent, error) {
	if !historicalConversationDLPEventValid(a, q) || !historicalConversationDLPEventValid(b, q) || a.Scope != b.Scope || a.Event.ID != b.Event.ID || a.Event.Device != b.Event.Device || !a.Event.At.Equal(b.Event.At) || a.Key != b.Key || a.Counted != b.Counted {
		return historicalConversationDLPEvent{}, errHistoricalArtifactEvidence
	}
	if b.Until.After(a.Until) {
		a.Until = b.Until
	}
	// An older marker without a locator cannot prove which decision was first.
	// Keep it unavailable, rather than inventing an attribution from a later row.
	if a.Trace == nil || b.Trace == nil {
		a.Trace = nil
	} else {
		if a.Trace.ID == b.Trace.ID && a.Trace.At.Equal(b.Trace.At) && !a.Trace.Until.Equal(b.Trace.Until) {
			return historicalConversationDLPEvent{}, errHistoricalArtifactEvidence
		}
		if historicalConversationTraceBefore(*b.Trace, *a.Trace) {
			a.Trace = b.Trace
		}
	}
	return a, nil
}
