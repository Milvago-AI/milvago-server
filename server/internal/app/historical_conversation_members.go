package app

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

type historicalConversationMemberProof struct {
	Members int64  `json:"members"`
	Counted int64  `json:"counted"`
	Digest  string `json:"digest"`
}

func historicalConversationMemberProofValid(p *historicalConversationMemberProof) bool {
	return p != nil && p.Members > 0 && p.Members <= 1<<40 && p.Counted >= 0 && p.Counted <= p.Members && historicalArtifactHex(p.Digest, 64)
}

func historicalConversationMemberDigest(v historicalConversationCounts) (string, error) {
	v.DLPValidUntil = v.DLPValidUntil.UTC()
	utc := func(p *historicalEventLocator) *historicalEventLocator {
		if p == nil {
			return nil
		}
		copy := *p
		copy.At = copy.At.UTC()
		return &copy
	}
	v.First, v.Last = utc(v.First), utc(v.Last)
	v.Model.At, v.Effort.At, v.Session.At = utc(v.Model.At), utc(v.Effort.At), utc(v.Session.At)
	wire, e := json.Marshal(v)
	defer clear(wire)
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256(wire)
	return hex.EncodeToString(sum[:]), nil
}

type historicalConversationMemberCodec struct {
	output *historicalConversationOutputCodec
	key    []byte
}

func newHistoricalConversationMemberCodec(now time.Time, root []byte, job historicalArtifactContext, q historicalQuery) (*historicalConversationMemberCodec, error) {
	output, e := newHistoricalConversationOutputCodec(now, root, job, q, "members")
	if e != nil {
		return nil, e
	}
	wire, e := json.Marshal(job)
	if e != nil {
		output.clear()
		return nil, e
	}
	key, e := hkdf.Key(sha256.New, root, nil, "milvago/history/conversation-member-index-root/v1\x00"+string(wire), 32)
	if e != nil {
		output.clear()
		return nil, e
	}
	return &historicalConversationMemberCodec{output, key}, nil
}

func (c *historicalConversationMemberCodec) clear() { clear(c.key); c.output.clear() }

func historicalConversationMemberAddress(group historicalConversationFactTokens, index uint64) (historicalConversationFactTokens, error) {
	if group.Scope == ([32]byte{}) || group.Event == ([32]byte{}) || index == 0 || index > 1<<40 {
		return historicalConversationFactTokens{}, errHistoricalArtifactEvidence
	}
	ordinal := (historicalConversationSortPosition{Row: index}).tokens()
	return historicalConversationFactTokens{Scope: group.Event, Event: ordinal.Event}, nil
}

func (c *historicalConversationMemberCodec) aad(group historicalConversationFactTokens, index uint64, n uint32) ([]byte, error) {
	k, e := historicalConversationMemberAddress(group, index)
	if e != nil || n == 0 {
		return nil, errHistoricalArtifactEvidence
	}
	return json.Marshal(historicalConversationFactContext{"conversation-member-index/v1", c.output.job, k, n})
}

func (c *historicalConversationMemberCodec) seal(group historicalConversationFactTokens, index uint64, n uint32, v historicalConversationOutputRow) ([]byte, error) {
	if v.Group != group || !c.output.valid(v) {
		return nil, errHistoricalArtifactEvidence
	}
	aad, e := c.aad(group, index, n)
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

func (c *historicalConversationMemberCodec) open(group historicalConversationFactTokens, index uint64, n uint32, cipher []byte) (historicalConversationOutputRow, error) {
	var empty historicalConversationOutputRow
	if len(cipher) < 29 || len(cipher) > historicalConversationFactLimit+28 {
		return empty, errHistoricalArtifactEvidence
	}
	aad, e := c.aad(group, index, n)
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
	if d.Decode(&v) != nil || v.Group != group || !c.output.valid(v) {
		return empty, errHistoricalArtifactEvidence
	}
	canonical, e := historicalConversationOutputJSON(v)
	defer clear(canonical)
	if e != nil || !bytes.Equal(wire, canonical) {
		return empty, errHistoricalArtifactEvidence
	}
	return v, nil
}

func historicalConversationCursorJSON(v any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if e := encoder.Encode(v); e != nil {
		return nil, e
	}
	wire := buffer.Bytes()
	wire = wire[:len(wire)-1]
	if len(wire) > 8192 {
		clear(wire)
		return nil, errHistoricalArtifactEvidence
	}
	return wire, nil
}

type historicalConversationMemberProgress struct {
	Phase    string                             `json:"phase"`
	Selected historicalEventCursor              `json:"selected"`
	Pass     uint8                              `json:"pass"`
	Earliest time.Time                          `json:"earliest"`
	Total    uint64                             `json:"total"`
	Read     uint64                             `json:"read"`
	Groups   uint64                             `json:"groups"`
	Group    historicalConversationFactTokens   `json:"group"`
	Ordinal  uint64                             `json:"ordinal"`
	Fold     *historicalConversationCounts      `json:"fold,omitempty"`
	Last     *historicalConversationOutputOrder `json:"last,omitempty"`
	Done     bool                               `json:"done"`
}

func decodeHistoricalConversationMemberProgress(wire []byte, q historicalQuery) (historicalConversationMemberProgress, error) {
	var p historicalConversationMemberProgress
	if len(wire) == 0 || len(wire) > 8192 || q.Family != "conversations" {
		return p, errHistoricalArtifactEvidence
	}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || p.Phase != "conversation-members-v1" || !p.Selected.Done || !historicalEventCursorValid(p.Selected, q) || !historicalConversationEarliestValid(p.Earliest, q, p.Total == 0) || p.Pass > 33 || p.Total > 1<<40 || p.Total > uint64(128)<<p.Pass || p.Read > p.Total || p.Groups > p.Read {
		return historicalConversationMemberProgress{}, errHistoricalArtifactEvidence
	}
	if p.Done {
		if p.Read != p.Total || p.Fold != nil || p.Last != nil || p.Ordinal != 0 || p.Group != (historicalConversationFactTokens{}) || (p.Total == 0) != (p.Groups == 0) {
			return historicalConversationMemberProgress{}, errHistoricalArtifactEvidence
		}
	} else if p.Read == 0 || p.Read == p.Total || p.Ordinal == 0 || p.Ordinal > p.Read || p.Groups > p.Read-p.Ordinal || p.Fold == nil || p.Last == nil || p.Last.Group != p.Group || p.Fold.ScopeToken != p.Group.Scope || p.Fold.Members != int64(p.Ordinal) || !historicalConversationCountsValid(*p.Fold, q) || !historicalConversationOutputOrderValid(*p.Last, q, "members") {
		return historicalConversationMemberProgress{}, errHistoricalArtifactEvidence
	}
	canonical, e := historicalConversationCursorJSON(p)
	defer clear(canonical)
	if e != nil || !bytes.Equal(wire, canonical) {
		return historicalConversationMemberProgress{}, errHistoricalArtifactEvidence
	}
	return p, nil
}

func (c *historicalConversationMemberCodec) read(ctx context.Context, tx pgx.Tx, job historicalJob, group historicalConversationFactTokens, after, count uint64) ([]historicalConversationOutputRow, error) {
	if tx == nil || job.Scope != c.output.job || count > 128 || after > 1<<40 || count > 1<<40-after {
		return nil, errHistoricalArtifactEvidence
	}
	if count == 0 {
		return nil, nil
	}
	zero := (historicalConversationSortPosition{Row: after}).tokens()
	rows, e := tx.Query(ctx, `SELECT event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_members WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token>$4 ORDER BY event_token LIMIT $5`, job.Scope.Organization, job.Scope.Job, group.Event[:], zero.Event[:], int(count))
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := make([]historicalConversationOutputRow, 0, count)
	for rows.Next() {
		var token, wire []byte
		var n uint32
		if e = rows.Scan(&token, &n, &wire); e != nil {
			return nil, e
		}
		ordinal := after + uint64(len(out)) + 1
		k, e := historicalConversationMemberAddress(group, ordinal)
		if e != nil || !bytes.Equal(token, k.Event[:]) || n == 0 || n > job.Checkpoint {
			return nil, errHistoricalArtifactEvidence
		}
		v, e := c.open(group, ordinal, n, wire)
		if e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	if uint64(len(out)) != count || !c.output.ordered(out, nil) {
		return nil, errHistoricalArtifactEvidence
	}
	return out, nil
}
