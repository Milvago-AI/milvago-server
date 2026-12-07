package app

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type historicalConversationMember struct {
	Fact    historicalConversationFact       `json:"fact"`
	Key     string                           `json:"key"`
	Counted bool                             `json:"counted"`
	DLP     *historicalConversationMemberDLP `json:"dlp,omitempty"`
}

type historicalConversationOutputRow struct {
	Group  historicalConversationFactTokens `json:"group"`
	Header *historicalConversationCounts    `json:"header,omitempty"`
	Member *historicalConversationMember    `json:"member,omitempty"`
}

// Only the comparison key is retained in the cursor. Carrying an entire header
// or member would unnecessarily approach the cursor's 8 KiB bound.
type historicalConversationOutputOrder struct {
	Group   historicalConversationFactTokens `json:"group"`
	At      time.Time                        `json:"at"`
	ID      string                           `json:"id,omitempty"`
	Device  string                           `json:"device,omitempty"`
	Key     string                           `json:"key,omitempty"`
	HasTime bool                             `json:"has_time"`
}

func historicalConversationOutputShapeValid(v historicalConversationOutputRow, q historicalQuery, kind string) bool {
	if v.Group.Scope == ([32]byte{}) || v.Group.Event == ([32]byte{}) {
		return false
	}
	switch kind {
	case "headers":
		return v.Member == nil && v.Header != nil && historicalConversationCountsValid(*v.Header, q) && v.Header.ScopeToken == v.Group.Scope && (!q.Filters.Conversation.hasDLP() || v.Header.Counted == v.Header.DLPEvents)
	case "members":
		if v.Header != nil || v.Member == nil || !historicalConversationFactValid(v.Member.Fact, q) {
			return false
		}
		key := historicalConversationKeyValid(v.Member.Key)
		return key && historicalQueryText(v.Member.Key, conversationKeyMax) && (v.Member.Counted || v.Member.Fact.Kind == "prompt" && v.Member.Fact.Characters == 0) && (v.Member.DLP == nil || v.Member.DLP.valid(v.Member.Fact.At)) && (!q.Filters.Conversation.hasDLP() || !v.Member.Counted || v.Member.DLP != nil)
	default:
		return false
	}
}

func (v historicalConversationOutputRow) order(kind string) historicalConversationOutputOrder {
	p := historicalConversationOutputOrder{Group: v.Group}
	if kind == "members" {
		p.At, p.ID, p.HasTime = v.Member.Fact.At, v.Member.Fact.ID, true
	} else {
		p.Device, p.Key = v.Header.Scope.Device, v.Header.Key
		if v.Header.Last != nil {
			p.At, p.HasTime = v.Header.Last.At, true
		}
	}
	return p
}

func historicalConversationOutputOrderValid(p historicalConversationOutputOrder, q historicalQuery, kind string) bool {
	if p.Group.Scope == ([32]byte{}) || p.Group.Event == ([32]byte{}) {
		return false
	}
	if p.HasTime {
		if p.At.Before(q.From) || !p.At.Before(q.Until) || p.At.Nanosecond()%1000 != 0 {
			return false
		}
	} else if !p.At.IsZero() {
		return false
	}
	if kind == "members" {
		return p.HasTime && historicalSourceUUID(p.ID) && p.Device == "" && p.Key == ""
	}
	key := historicalConversationKeyValid(p.Key)
	return kind == "headers" && p.ID == "" && historicalSourceUUID(p.Device) && key && historicalQueryText(p.Key, conversationKeyMax)
}

func compareHistoricalConversationOutputOrder(a, b historicalConversationOutputOrder, kind string) int {
	groups := func() int {
		if n := bytes.Compare(a.Group.Scope[:], b.Group.Scope[:]); n != 0 {
			return n
		}
		return bytes.Compare(a.Group.Event[:], b.Group.Event[:])
	}
	if kind == "members" {
		if n := groups(); n != 0 {
			return n
		}
	}
	if a.HasTime != b.HasTime {
		if a.HasTime {
			return -1
		}
		return 1
	}
	if a.At.After(b.At) {
		return -1
	}
	if a.At.Before(b.At) {
		return 1
	}
	if kind == "members" {
		return strings.Compare(b.ID, a.ID)
	}
	if n := strings.Compare(b.Device, a.Device); n != 0 {
		return n
	}
	if n := strings.Compare(b.Key, a.Key); n != 0 {
		return n
	}
	return -groups()
}

type historicalConversationOutputCodec struct {
	now              time.Time
	job              historicalArtifactContext
	q                historicalQuery
	kind             string
	master, raw, key []byte
}

func newHistoricalConversationOutputCodec(now time.Time, master []byte, job historicalArtifactContext, q historicalQuery, kind string) (*historicalConversationOutputCodec, error) {
	if (kind != "headers" && kind != "members") || !historicalConversationFactScope(now, job, q) {
		return nil, errHistoricalArtifactEvidence
	}
	raw, e := historicalConversationRawGroupRoot(now, master, job)
	if e != nil {
		return nil, e
	}
	wire, e := json.Marshal(job)
	if e != nil {
		clear(raw)
		return nil, e
	}
	key, e := hkdf.Key(sha256.New, master, nil, "milvago/history/conversation-output-"+kind+"-root/v1\x00"+string(wire), 32)
	if e != nil {
		clear(raw)
		return nil, e
	}
	return &historicalConversationOutputCodec{now, job, q, kind, master, raw, key}, nil
}

func (c *historicalConversationOutputCodec) clear() { clear(c.raw); clear(c.key) }

func (c *historicalConversationOutputCodec) valid(v historicalConversationOutputRow) bool {
	if !historicalConversationOutputShapeValid(v, c.q, c.kind) {
		return false
	}
	var scope historicalConversationScope
	var key string
	if c.kind == "headers" {
		scope, key = v.Header.Scope, v.Header.Key
	} else {
		f := v.Member.Fact
		scope, key = historicalConversationScope{f.Device, f.Source, f.Tool, f.Provider}, v.Member.Key
	}
	exact, e := historicalConversationRawGroupAddress(c.raw, scope, key)
	return e == nil && exact == v.Group
}

func historicalConversationOutputJSON(v historicalConversationOutputRow) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if e := encoder.Encode(v); e != nil {
		return nil, e
	}
	wire := buffer.Bytes()
	return wire[:len(wire)-1], nil
}

func (c *historicalConversationOutputCodec) aad(p historicalConversationSortPosition, n uint32) ([]byte, error) {
	wire, e := historicalConversationSortAAD(c.job, p, n)
	if e != nil {
		return nil, e
	}
	return append([]byte("conversation-output-"+c.kind+"/v1\x00"), wire...), nil
}

func (c *historicalConversationOutputCodec) seal(p historicalConversationSortPosition, n uint32, v historicalConversationOutputRow) ([]byte, error) {
	if !c.valid(v) {
		return nil, errHistoricalArtifactEvidence
	}
	aad, e := c.aad(p, n)
	if e != nil {
		return nil, e
	}
	aead, e := historicalArtifactAEAD(c.key, aad)
	if e != nil {
		return nil, e
	}
	wire, e := historicalConversationOutputJSON(v)
	defer clear(wire)
	if e != nil || len(wire) > historicalConversationFactLimit {
		return nil, errHistoricalArtifactEvidence
	}
	return aead.Seal(nil, nil, wire, aad), nil
}

func (c *historicalConversationOutputCodec) open(p historicalConversationSortPosition, n uint32, cipher []byte) (historicalConversationOutputRow, error) {
	var empty historicalConversationOutputRow
	if len(cipher) < 29 || len(cipher) > historicalConversationFactLimit+28 {
		return empty, errHistoricalArtifactEvidence
	}
	aad, e := c.aad(p, n)
	if e != nil {
		return empty, e
	}
	aead, e := historicalArtifactAEAD(c.key, aad)
	if e != nil {
		return empty, e
	}
	wire, e := aead.Open(nil, nil, cipher, aad)
	defer clear(wire)
	if e != nil {
		return empty, errHistoricalArtifactEvidence
	}
	var v historicalConversationOutputRow
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || !c.valid(v) {
		return empty, errHistoricalArtifactEvidence
	}
	canonical, e := historicalConversationOutputJSON(v)
	defer clear(canonical)
	if e != nil || !bytes.Equal(wire, canonical) {
		return empty, errHistoricalArtifactEvidence
	}
	return v, nil
}

func (c *historicalConversationOutputCodec) compare(a, b historicalConversationOutputRow) int {
	return compareHistoricalConversationOutputOrder(a.order(c.kind), b.order(c.kind), c.kind)
}

func (c *historicalConversationOutputCodec) ordered(rows []historicalConversationOutputRow, last *historicalConversationOutputOrder) bool {
	if last != nil && !historicalConversationOutputOrderValid(*last, c.q, c.kind) {
		return false
	}
	for _, v := range rows {
		if !c.valid(v) {
			return false
		}
		next := v.order(c.kind)
		if last != nil && compareHistoricalConversationOutputOrder(*last, next, c.kind) >= 0 {
			return false
		}
		last = &next
	}
	return true
}

func (c *historicalConversationOutputCodec) merge(left, right []historicalConversationOutputRow, last *historicalConversationOutputOrder) ([]historicalConversationOutputRow, int, int, error) {
	if len(left) > 64 || len(right) > 64 || !c.ordered(left, nil) || !c.ordered(right, nil) {
		return nil, 0, 0, errHistoricalArtifactEvidence
	}
	out := make([]historicalConversationOutputRow, 0, 64)
	a, b := 0, 0
	for len(out) < 64 && (a < len(left) || b < len(right)) {
		if b == len(right) || a < len(left) && c.compare(left[a], right[b]) < 0 {
			out = append(out, left[a])
			a++
		} else {
			out = append(out, right[b])
			b++
		}
	}
	if !c.ordered(out, last) {
		return nil, 0, 0, errHistoricalArtifactEvidence
	}
	return out, a, b, nil
}

func (c *historicalConversationOutputCodec) source(ctx context.Context, tx pgx.Tx, job historicalJob, after historicalConversationFactTokens) ([]historicalConversationOutputRow, historicalConversationFactTokens, error) {
	if c.kind == "headers" {
		return c.headers(ctx, tx, job, after)
	}
	facts, next, e := historicalConversationSelectedParts(ctx, tx, job, c.now, c.master, c.q, after)
	if e != nil {
		return nil, after, e
	}
	resolved, e := resolveHistoricalConversationFacts(ctx, tx, job, c.now, c.master, facts)
	if e != nil {
		return nil, after, e
	}
	partials := make([]historicalConversationCounts, 0, len(facts))
	positions := map[historicalConversationFactTokens]int{}
	addresses := make([]historicalConversationFactTokens, len(facts))
	for i, v := range resolved {
		f := v.Fact
		scope := historicalConversationScope{f.Device, f.Source, f.Tool, f.Provider}
		k, e := historicalConversationRawGroupAddress(c.raw, scope, v.InitialKey)
		if e != nil {
			return nil, after, e
		}
		addresses[i] = k
		if at, ok := positions[k]; ok {
			if partials[at].Scope != scope || partials[at].Key != v.InitialKey {
				return nil, after, errHistoricalArtifactEvidence
			}
			continue
		}
		positions[k] = len(partials)
		partials = append(partials, historicalConversationCountsFromFact(v, k.Scope))
	}
	aliases, e := canonicalizeHistoricalConversationCounts(ctx, tx, job, c.now, c.master, c.q, partials)
	if e != nil {
		return nil, after, e
	}
	dlp, e := readHistoricalConversationMemberDLP(ctx, tx, job, c.now, c.master, c.q, resolved)
	if e != nil {
		return nil, after, e
	}
	out := make([]historicalConversationOutputRow, 0, len(facts))
	for i, v := range resolved {
		alias := aliases[positions[addresses[i]]]
		k, e := historicalConversationRawGroupAddress(c.raw, alias.Scope, alias.Key)
		if e != nil {
			return nil, after, e
		}
		member := historicalConversationMember{Fact: v.Fact, Key: alias.Key, Counted: !v.AttachmentOnly, DLP: dlp[i]}
		out = append(out, historicalConversationOutputRow{Group: k, Member: &member})
	}
	return out, next, nil
}

func (c *historicalConversationOutputCodec) headers(ctx context.Context, tx pgx.Tx, job historicalJob, after historicalConversationFactTokens) ([]historicalConversationOutputRow, historicalConversationFactTokens, error) {
	rows, e := tx.Query(ctx, `SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_canonical_counts WHERE organization_id=$1 AND job_id=$2 AND (scope_token,event_token)>($3::bytea,$4::bytea) ORDER BY scope_token,event_token LIMIT 128`, job.Scope.Organization, job.Scope.Job, after.Scope[:], after.Event[:])
	if e != nil {
		return nil, after, e
	}
	defer rows.Close()
	out := make([]historicalConversationOutputRow, 0, 128)
	next := after
	for rows.Next() {
		var a, b, wire []byte
		var n uint32
		if e = rows.Scan(&a, &b, &n, &wire); e != nil {
			return nil, after, e
		}
		if len(a) != 32 || len(b) != 32 || n == 0 || n > job.Checkpoint || len(out) >= 128 {
			return nil, after, errHistoricalArtifactEvidence
		}
		k := historicalConversationFactTokens{[32]byte(a), [32]byte(b)}
		v, e := openHistoricalConversationCanonicalCounts(c.now, c.master, job.Scope, c.q, k, n, wire)
		if e != nil || !historicalConversationDLPCountCurrent(v, c.now) {
			return nil, after, errHistoricalArtifactEvidence
		}
		out = append(out, historicalConversationOutputRow{Group: k, Header: &v})
		next = k
	}
	if e = rows.Err(); e != nil {
		return nil, after, e
	}
	parts := make([]historicalConversationCounts, len(out))
	for i, v := range out {
		parts[i] = *v.Header
	}
	if e = requireHistoricalConversationMemberProofs(ctx, tx, job, c.now, c.master, c.q, parts); e != nil {
		return nil, after, e
	}
	return out, next, nil
}
