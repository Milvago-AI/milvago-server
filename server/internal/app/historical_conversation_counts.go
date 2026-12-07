package app

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"math"
	"strings"
	"time"
)

type historicalConversationLabel struct {
	Value string                  `json:"value"`
	At    *historicalEventLocator `json:"at,omitempty"`
}

// These counters cover the selected interval. The context minimum used for
// chronological recovery is kept separately in historical_conversation_raw_groups.
type historicalConversationCounts struct {
	Scope         historicalConversationScope `json:"scope"`
	ScopeToken    [32]byte                    `json:"scope_token"`
	Key           string                      `json:"key"`
	Members       int64                       `json:"members"`
	Counted       int64                       `json:"counted"`
	Prompts       int64                       `json:"prompts"`
	Responses     int64                       `json:"responses"`
	Navigations   int64                       `json:"navigations"`
	Blocked       int64                       `json:"blocked"`
	Redirected    int64                       `json:"redirected"`
	DLPEvents     int64                       `json:"dlp_events"`
	DLPValidUntil time.Time                   `json:"dlp_valid_until"`
	HasAttachment bool                        `json:"has_attachment"`
	First         *historicalEventLocator     `json:"first,omitempty"`
	Last          *historicalEventLocator     `json:"last,omitempty"`
	Model         historicalConversationLabel `json:"model"`
	Effort        historicalConversationLabel `json:"effort"`
	Session       historicalConversationLabel `json:"session"`
}

func historicalConversationLocatorCompare(a, b historicalEventLocator) int {
	if a.At.Before(b.At) {
		return -1
	}
	if a.At.After(b.At) {
		return 1
	}
	if n := strings.Compare(a.ID, b.ID); n != 0 {
		return n
	}
	return strings.Compare(a.Device, b.Device)
}

func historicalConversationCountsValid(v historicalConversationCounts, q historicalQuery) bool {
	key := historicalConversationKeyValid(v.Key)
	if q.Family != "conversations" || !v.Scope.valid() || v.ScopeToken == ([32]byte{}) || !key || !historicalQueryText(v.Key, conversationKeyMax) || v.Members < 1 || v.Counted < 0 || v.Counted > v.Members {
		return false
	}
	if v.DLPEvents < 0 || v.DLPEvents > v.Counted ||
		(v.DLPEvents == 0 && !v.DLPValidUntil.IsZero()) ||
		(v.DLPEvents > 0 && (v.DLPValidUntil.Year() < 1970 || v.DLPValidUntil.Year() > 9999 || v.DLPValidUntil.Nanosecond()%1000 != 0 || !v.DLPValidUntil.After(q.From))) {
		return false
	}
	remaining := v.Counted
	for _, n := range []int64{v.Prompts, v.Responses, v.Navigations} {
		if n < 0 || n > remaining {
			return false
		}
		remaining -= n
	}
	if v.Blocked < 0 || v.Redirected < 0 || v.Blocked > v.Counted || v.Redirected > v.Counted-v.Blocked {
		return false
	}
	locator := func(at *historicalEventLocator) bool {
		return at != nil && historicalSourceUUID(at.ID) && at.Device == v.Scope.Device && !at.At.Before(q.From) && at.At.Before(q.Until) && at.At.Nanosecond()%1000 == 0
	}
	if v.Counted == 0 {
		if v.First != nil || v.Last != nil {
			return false
		}
	} else if !locator(v.First) || !locator(v.Last) || historicalConversationLocatorCompare(*v.First, *v.Last) > 0 {
		return false
	}
	for _, label := range []struct {
		v     historicalConversationLabel
		limit int
	}{{v.Model, 1024}, {v.Effort, 200}, {v.Session, 16}} {
		if label.v.Value == "" {
			if label.v.At != nil {
				return false
			}
			continue
		}
		if !historicalQueryText(label.v.Value, label.limit) || !locator(label.v.At) || v.Counted == 0 || historicalConversationLocatorCompare(*label.v.At, *v.First) < 0 || historicalConversationLocatorCompare(*label.v.At, *v.Last) > 0 {
			return false
		}
	}
	return v.Session.Value == "" || v.Session.Value == "signed_in" || v.Session.Value == "signed_out"
}

func historicalConversationCountsFromFact(item historicalConversationResolvedFact, token [32]byte) historicalConversationCounts {
	f := item.Fact
	v := historicalConversationCounts{Scope: historicalConversationScope{f.Device, f.Source, f.Tool, f.Provider}, ScopeToken: token, Key: item.InitialKey, Members: 1, HasAttachment: f.HasAttachment}
	if item.AttachmentOnly {
		return v
	}
	v.Counted = 1
	switch f.Kind {
	case "prompt":
		v.Prompts = 1
	case "response":
		v.Responses = 1
	case "navigation":
		v.Navigations = 1
	}
	switch f.Action {
	case "blocked":
		v.Blocked = 1
	case "redirected":
		v.Redirected = 1
	}
	at := historicalEventLocator{ID: f.ID, Device: f.Device, At: f.At.UTC()}
	first, last := at, at
	v.First = &first
	v.Last = &last
	label := func(value string) historicalConversationLabel {
		if value == "" {
			return historicalConversationLabel{}
		}
		copy := at
		return historicalConversationLabel{value, &copy}
	}
	v.Model = label(f.Model)
	v.Effort = label(f.Effort)
	v.Session = label(f.Session)
	return v
}

func mergeHistoricalConversationCounts(a, b historicalConversationCounts, q historicalQuery) (historicalConversationCounts, error) {
	if !historicalConversationCountsValid(a, q) || !historicalConversationCountsValid(b, q) || a.Scope != b.Scope || a.ScopeToken != b.ScopeToken || a.Key != b.Key {
		return historicalConversationCounts{}, errHistoricalArtifactEvidence
	}
	result := a
	if a.First != nil {
		copy := *a.First
		result.First = &copy
	}
	if a.Last != nil {
		copy := *a.Last
		result.Last = &copy
	}
	for _, label := range []*historicalConversationLabel{&result.Model, &result.Effort, &result.Session} {
		if label.At != nil {
			copy := *label.At
			label.At = &copy
		}
	}
	for _, pair := range []struct {
		dst *int64
		n   int64
	}{{&result.Members, b.Members}, {&result.Counted, b.Counted}, {&result.Prompts, b.Prompts}, {&result.Responses, b.Responses}, {&result.Navigations, b.Navigations}, {&result.Blocked, b.Blocked}, {&result.Redirected, b.Redirected}, {&result.DLPEvents, b.DLPEvents}} {
		if *pair.dst > math.MaxInt64-pair.n {
			return historicalConversationCounts{}, errHistoricalArtifactEvidence
		}
		*pair.dst += pair.n
	}
	if b.DLPEvents > 0 && (result.DLPValidUntil.IsZero() || b.DLPValidUntil.Before(result.DLPValidUntil)) {
		result.DLPValidUntil = b.DLPValidUntil
	}
	result.HasAttachment = a.HasAttachment || b.HasAttachment
	if b.First != nil && (a.First == nil || historicalConversationLocatorCompare(*b.First, *a.First) < 0) {
		copy := *b.First
		result.First = &copy
	}
	if b.Last != nil && (a.Last == nil || historicalConversationLocatorCompare(*b.Last, *a.Last) > 0) {
		copy := *b.Last
		result.Last = &copy
	}
	for _, pair := range []struct {
		dst *historicalConversationLabel
		b   historicalConversationLabel
	}{{&result.Model, b.Model}, {&result.Effort, b.Effort}, {&result.Session, b.Session}} {
		if pair.b.At != nil && pair.dst.At != nil && historicalConversationLocatorCompare(*pair.b.At, *pair.dst.At) == 0 && pair.b.Value != pair.dst.Value {
			return historicalConversationCounts{}, errHistoricalArtifactEvidence
		}
		if pair.b.At != nil && (pair.dst.At == nil || historicalConversationLocatorCompare(*pair.b.At, *pair.dst.At) > 0) {
			copy := *pair.b.At
			*pair.dst = historicalConversationLabel{pair.b.Value, &copy}
		}
	}
	if !historicalConversationCountsValid(result, q) {
		return historicalConversationCounts{}, errHistoricalArtifactEvidence
	}
	return result, nil
}

func historicalConversationCountsRoot(now time.Time, root []byte, job historicalArtifactContext) ([]byte, error) {
	if len(root) != 32 || job.Purpose != "request" || job.Index != 0 || job.limit(now) == 0 {
		return nil, errHistoricalArtifactEvidence
	}
	wire, err := json.Marshal(job)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, root, nil, "milvago/history/conversation-counts-root/v1\x00"+string(wire), 32)
}

func historicalConversationCountsAddress(now time.Time, root []byte, job historicalArtifactContext, v historicalConversationCounts) (historicalConversationFactTokens, error) {
	key, err := historicalConversationRawGroupRoot(now, root, job)
	if err != nil {
		return historicalConversationFactTokens{}, err
	}
	defer clear(key)
	tokens, err := historicalConversationRawGroupAddress(key, v.Scope, v.Key)
	if err != nil || tokens.Scope != v.ScopeToken {
		return historicalConversationFactTokens{}, errHistoricalArtifactEvidence
	}
	return tokens, nil
}

func sealHistoricalConversationCounts(now time.Time, root []byte, job historicalArtifactContext, q historicalQuery, n uint32, v historicalConversationCounts) (historicalConversationFactTokens, []byte, error) {
	var empty historicalConversationFactTokens
	if n == 0 || !historicalConversationFactScope(now, job, q) || !historicalConversationCountsValid(v, q) {
		return empty, nil, errHistoricalArtifactEvidence
	}
	tokens, err := historicalConversationCountsAddress(now, root, job, v)
	if err != nil {
		return empty, nil, err
	}
	key, err := historicalConversationCountsRoot(now, root, job)
	if err != nil {
		return empty, nil, err
	}
	defer clear(key)
	aad, err := json.Marshal(historicalConversationFactContext{"conversation-counts/v1", job, tokens, n})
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

func openHistoricalConversationCounts(now time.Time, root []byte, job historicalArtifactContext, q historicalQuery, tokens historicalConversationFactTokens, n uint32, cipher []byte) (historicalConversationCounts, error) {
	var empty historicalConversationCounts
	if n == 0 || !historicalConversationFactScope(now, job, q) || len(cipher) < 29 || len(cipher) > historicalConversationFactLimit+28 {
		return empty, errHistoricalArtifactEvidence
	}
	key, err := historicalConversationCountsRoot(now, root, job)
	if err != nil {
		return empty, err
	}
	defer clear(key)
	aad, err := json.Marshal(historicalConversationFactContext{"conversation-counts/v1", job, tokens, n})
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
