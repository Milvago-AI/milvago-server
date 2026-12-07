package app

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"github.com/jackc/pgx/v5"
	"strings"
	"time"
)

func historicalConversationAliasValid(v historicalConversationAlias) bool {
	if v.MemberProof != nil && (v.Initial != v.Canonical || !historicalConversationMemberProofValid(v.MemberProof)) {
		return false
	}
	a := historicalConversationKeyValid(v.Initial)
	b := historicalConversationKeyValid(v.Canonical)
	return v.Scope.valid() && v.ScopeToken != ([32]byte{}) && a && b && historicalQueryText(v.Initial, conversationKeyMax) && historicalQueryText(v.Canonical, conversationKeyMax) &&
		(v.Initial == v.Canonical || v.Scope.recoverOpening() && !strings.HasPrefix(v.Initial, "conv:") && strings.HasPrefix(v.Canonical, "conv:"))
}

func historicalConversationAliasAddress(now time.Time, root []byte, job historicalArtifactContext, v historicalConversationAlias) (historicalConversationFactTokens, error) {
	if !historicalConversationAliasValid(v) {
		return historicalConversationFactTokens{}, errHistoricalArtifactEvidence
	}
	key, e := historicalConversationRawGroupRoot(now, root, job)
	if e != nil {
		return historicalConversationFactTokens{}, e
	}
	defer clear(key)
	k, e := historicalConversationRawGroupAddress(key, v.Scope, v.Initial)
	if e != nil || k.Scope != v.ScopeToken {
		return historicalConversationFactTokens{}, errHistoricalArtifactEvidence
	}
	return k, nil
}

func historicalConversationAliasRoot(now time.Time, root []byte, job historicalArtifactContext) ([]byte, error) {
	if len(root) != 32 || job.Purpose != "request" || job.Index != 0 || job.limit(now) == 0 {
		return nil, errHistoricalArtifactEvidence
	}
	wire, e := json.Marshal(job)
	if e != nil {
		return nil, e
	}
	return hkdf.Key(sha256.New, root, nil, "milvago/history/conversation-alias-root/v1\x00"+string(wire), 32)
}

func sealHistoricalConversationAlias(now time.Time, root []byte, job historicalArtifactContext, n uint32, v historicalConversationAlias) (historicalConversationFactTokens, []byte, error) {
	var empty historicalConversationFactTokens
	if n == 0 {
		return empty, nil, errHistoricalArtifactEvidence
	}
	k, e := historicalConversationAliasAddress(now, root, job, v)
	if e != nil {
		return empty, nil, e
	}
	key, e := historicalConversationAliasRoot(now, root, job)
	if e != nil {
		return empty, nil, e
	}
	defer clear(key)
	aad, e := json.Marshal(historicalConversationFactContext{"conversation-alias/v1", job, k, n})
	if e != nil {
		return empty, nil, e
	}
	aead, e := historicalArtifactAEAD(key, aad)
	if e != nil {
		return empty, nil, e
	}
	wire, e := json.Marshal(v)
	defer clear(wire)
	if e != nil || len(wire) > historicalConversationFactLimit {
		return empty, nil, errHistoricalArtifactEvidence
	}
	return k, aead.Seal(nil, nil, wire, aad), nil
}

func openHistoricalConversationAlias(now time.Time, root []byte, job historicalArtifactContext, k historicalConversationFactTokens, n uint32, cipher []byte) (historicalConversationAlias, error) {
	var empty historicalConversationAlias
	if n == 0 || len(cipher) < 29 || len(cipher) > historicalConversationFactLimit+28 {
		return empty, errHistoricalArtifactEvidence
	}
	key, e := historicalConversationAliasRoot(now, root, job)
	if e != nil {
		return empty, e
	}
	defer clear(key)
	aad, e := json.Marshal(historicalConversationFactContext{"conversation-alias/v1", job, k, n})
	if e != nil {
		return empty, e
	}
	aead, e := historicalArtifactAEAD(key, aad)
	if e != nil {
		return empty, e
	}
	wire, e := aead.Open(nil, nil, cipher, aad)
	defer clear(wire)
	if e != nil {
		return empty, errHistoricalArtifactEvidence
	}
	var v historicalConversationAlias
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || !historicalConversationAliasValid(v) {
		return empty, errHistoricalArtifactEvidence
	}
	canonical, e := json.Marshal(v)
	defer clear(canonical)
	if e != nil || !bytes.Equal(wire, canonical) {
		return empty, errHistoricalArtifactEvidence
	}
	exact, e := historicalConversationAliasAddress(now, root, job, v)
	if e != nil || exact != k {
		return empty, errHistoricalArtifactEvidence
	}
	return v, nil
}

type historicalConversationAliasProgress struct {
	Phase    string                            `json:"phase"`
	Selected historicalEventCursor             `json:"selected"`
	Pass     uint8                             `json:"pass"`
	Total    uint64                            `json:"total"`
	Read     uint64                            `json:"read"`
	Reduce   historicalConversationGroupCursor `json:"reduce"`
}

func decodeHistoricalConversationAliasProgress(wire []byte, q historicalQuery) (historicalConversationAliasProgress, error) {
	var p historicalConversationAliasProgress
	if len(wire) == 0 || len(wire) > 16384 || q.Family != "conversations" {
		return p, errHistoricalArtifactEvidence
	}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || p.Phase != "conversation-alias-v1" || !p.Selected.Done || !historicalEventCursorValid(p.Selected, q) || p.Pass > 33 || p.Total > 1<<40 || p.Read > p.Total || !historicalConversationGroupCursorValid(p.Reduce) || (p.Read == p.Total) != p.Reduce.Done || p.Read > 0 && !p.Reduce.Done && p.Reduce.Last == nil {
		return historicalConversationAliasProgress{}, errHistoricalArtifactEvidence
	}
	canonical, e := json.Marshal(p)
	defer clear(canonical)
	if e != nil || !bytes.Equal(wire, canonical) {
		return historicalConversationAliasProgress{}, errHistoricalArtifactEvidence
	}
	return p, nil
}

func historicalConversationChargeTx(ctx context.Context, tx pgx.Tx, job historicalJob, delta int64) error {
	if delta > job.Reserved-job.Used {
		return errHistoricalJobQuota
	}
	changed, e := tx.Exec(ctx, `UPDATE public.historical_jobs SET used_bytes=used_bytes+$5 WHERE organization_id=$1 AND job_id=$2 AND state='running' AND lease_id=$3 AND checkpoint_index=$4 AND lease_until>clock_timestamp() AND expires_at>clock_timestamp() AND used_bytes+$5 BETWEEN 0 AND reserved_bytes`, job.Scope.Organization, job.Scope.Job, job.Lease, int64(job.Checkpoint), delta)
	if e != nil {
		return e
	}
	if changed.RowsAffected() != 1 {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func writeHistoricalConversationAliasesTx(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, aliases []historicalConversationAlias) (int64, error) {
	if len(aliases) > 128 || job.Checkpoint == ^uint32(0) {
		return 0, errHistoricalArtifactEvidence
	}
	if len(aliases) == 0 {
		return 0, nil
	}
	scopes, events, wires := make([][]byte, len(aliases)), make([][]byte, len(aliases)), make([][]byte, len(aliases))
	seen := map[historicalConversationFactTokens]bool{}
	var charge int64
	for i, v := range aliases {
		k, wire, e := sealHistoricalConversationAlias(now, root, job.Scope, job.Checkpoint+1, v)
		if e != nil || seen[k] {
			return 0, errHistoricalArtifactEvidence
		}
		seen[k] = true
		scopes[i], events[i], wires[i] = k.Scope[:], k.Event[:], wire
		charge += int64(len(wire) + historicalConversationFactCharge)
	}
	tag, e := tx.Exec(ctx, `INSERT INTO public.historical_conversation_aliases(organization_id,job_id,scope_token,event_token,checkpoint_index,fact_cipher) SELECT $1::uuid,$2::uuid,w.scope_token,w.event_token,$5::bigint,w.fact_cipher FROM unnest($3::bytea[],$4::bytea[],$6::bytea[])w(scope_token,event_token,fact_cipher)`, job.Scope.Organization, job.Scope.Job, scopes, events, int64(job.Checkpoint+1), wires)
	if e != nil {
		return 0, e
	}
	if tag.RowsAffected() != int64(len(aliases)) {
		return 0, errHistoricalArtifactEvidence
	}
	return charge, nil
}

func (s *historicalJobStore) advanceHistoricalConversationAliases(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalConversationScanWork, error) {
	var empty historicalConversationScanWork
	if s == nil || ring == nil {
		return empty, errHistoricalArtifactEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, e := s.beginAuthorizedFrame(ctx, claimed, role)
	if e != nil {
		return empty, e
	}
	defer rollbackReadmodelWork(tx)
	job, now, e := historicalFrameJob(ctx, tx, claimed)
	if e != nil {
		return empty, e
	}
	if job.Query.Family != "conversations" || job.Pages != 0 || job.Checkpoint == 0 || job.Checkpoint == ^uint32(0) {
		return empty, errHistoricalArtifactEvidence
	}
	if present, e := lockHistoricalConversationAliases(ctx, tx); e != nil || !present {
		if e != nil {
			return empty, e
		}
		return empty, errHistoricalArtifactEvidence
	}
	if present, e := lockHistoricalConversationSortRuns(ctx, tx); e != nil || !present {
		if e != nil {
			return empty, e
		}
		return empty, errHistoricalArtifactEvidence
	}
	ring.mu.RLock()
	defer ring.mu.RUnlock()
	root := ring.keys[job.Scope.KeyID]
	wire, e := openHistoricalArtifact(now, root, job.Scope, job.Request)
	if e != nil {
		return empty, e
	}
	_, q, e := decodeHistoricalRequest(now, job, wire)
	clear(wire)
	if e != nil {
		return empty, e
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	wire, e = openHistoricalArtifact(now, root, scope, job.Cursor)
	if e != nil {
		return empty, e
	}
	p, e := decodeHistoricalConversationAliasProgress(wire, q)
	if e != nil {
		previous, e := decodeHistoricalConversationSortProgress(wire, q)
		if e != nil || previous.Stage != "done" {
			clear(wire)
			return empty, errHistoricalArtifactEvidence
		}
		p = historicalConversationAliasProgress{Phase: "conversation-alias-v1", Selected: previous.Selected, Pass: previous.Pass, Total: previous.Total}
	}
	clear(wire)
	if p.Reduce.Done {
		return historicalConversationScanWork{ScanComplete: true}, nil
	}
	groups, _, e := historicalConversationSortRun(ctx, tx, job, now, root, p.Pass, 0, p.Read, min(uint64(64), p.Total-p.Read))
	if e != nil {
		return empty, e
	}
	finish := p.Read+uint64(len(groups)) == p.Total
	aliases, next, e := reduceHistoricalConversationGroups(p.Reduce, groups, finish)
	if e != nil {
		return empty, e
	}
	delta, e := writeHistoricalConversationAliasesTx(ctx, tx, job, now, root, aliases)
	if e != nil {
		return empty, e
	}
	removed, e := deleteHistoricalConversationSortRun(ctx, tx, job, p.Pass, 0, p.Read, uint64(len(groups)))
	if e != nil {
		return empty, e
	}
	delta -= removed
	if e = historicalConversationChargeTx(ctx, tx, job, delta); e != nil {
		return empty, e
	}
	p.Read += uint64(len(groups))
	p.Reduce = next
	wire, e = json.Marshal(p)
	if e != nil {
		return empty, e
	}
	defer clear(wire)
	if _, e = decodeHistoricalConversationAliasProgress(wire, q); e != nil {
		return empty, e
	}
	scope.Index = job.Checkpoint + 1
	checkpoint, e := sealHistoricalArtifact(now, root, scope, wire)
	if e != nil {
		return empty, e
	}
	if e = s.publishBatchTx(ctx, tx, job.Scope, job.Lease, historicalBatch{Checkpoint: job.Checkpoint, Cursor: checkpoint}); e != nil {
		return empty, e
	}
	tag, e := tx.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=least(expires_at,clock_timestamp()+interval '30 seconds') WHERE organization_id=$1 AND job_id=$2 AND state='running' AND lease_id=$3 AND expires_at>clock_timestamp()`, job.Scope.Organization, job.Scope.Job, job.Lease)
	if e != nil {
		return empty, e
	}
	if tag.RowsAffected() != 1 {
		return empty, errHistoricalArtifactEvidence
	}
	if e = tx.Commit(ctx); e != nil {
		return empty, e
	}
	return historicalConversationScanWork{Scanned: len(groups), Stored: len(aliases), ScanComplete: next.Done}, nil
}

func canonicalizeHistoricalConversationCounts(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, q historicalQuery, parts []historicalConversationCounts) ([]historicalConversationCounts, error) {
	if len(parts) > 128 {
		return nil, errHistoricalArtifactEvidence
	}
	if len(parts) == 0 {
		return nil, nil
	}
	scopes, events := make([][]byte, len(parts)), make([][]byte, len(parts))
	positions := map[historicalConversationFactTokens]int{}
	for i, v := range parts {
		if !historicalConversationCountsValid(v, q) || !historicalConversationDLPCountCurrent(v, now) {
			return nil, errHistoricalArtifactEvidence
		}
		k, e := historicalConversationCountsAddress(now, root, job.Scope, v)
		if e != nil {
			return nil, e
		}
		if _, ok := positions[k]; ok {
			return nil, errHistoricalArtifactEvidence
		}
		positions[k] = i
		scopes[i], events[i] = k.Scope[:], k.Event[:]
	}
	rows, e := tx.Query(ctx, `SELECT v.scope_token,v.event_token,v.checkpoint_index,v.fact_cipher FROM unnest($3::bytea[],$4::bytea[])w(scope_token,event_token) JOIN LATERAL(SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_aliases WHERE organization_id=$1 AND job_id=$2 AND scope_token=w.scope_token AND event_token=w.event_token OFFSET 0)v ON true`, job.Scope.Organization, job.Scope.Job, scopes, events)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := append([]historicalConversationCounts(nil), parts...)
	seen := map[historicalConversationFactTokens]bool{}
	for rows.Next() {
		var a, b, wire []byte
		var n uint32
		if e = rows.Scan(&a, &b, &n, &wire); e != nil {
			return nil, e
		}
		if len(a) != 32 || len(b) != 32 || n == 0 || n > job.Checkpoint {
			return nil, errHistoricalArtifactEvidence
		}
		k := historicalConversationFactTokens{[32]byte(a), [32]byte(b)}
		i, ok := positions[k]
		if !ok || seen[k] {
			return nil, errHistoricalArtifactEvidence
		}
		v, e := openHistoricalConversationAlias(now, root, job.Scope, k, n, wire)
		if e != nil || v.Scope != parts[i].Scope || v.ScopeToken != parts[i].ScopeToken || v.Initial != parts[i].Key {
			return nil, errHistoricalArtifactEvidence
		}
		out[i].Key = v.Canonical
		seen[k] = true
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	if len(seen) != len(parts) {
		return nil, errHistoricalArtifactEvidence
	}
	return out, nil
}
