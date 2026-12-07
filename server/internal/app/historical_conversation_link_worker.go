package app

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

type historicalConversationLinkProgress struct {
	Phase    string                           `json:"phase"`
	Selected historicalEventCursor            `json:"selected"`
	After    historicalConversationFactTokens `json:"after"`
	Done     bool                             `json:"done"`
}

func decodeHistoricalConversationLinkProgress(wire []byte, q historicalQuery) (historicalConversationLinkProgress, error) {
	var p historicalConversationLinkProgress
	if len(wire) == 0 || len(wire) > 8192 || q.Family != "conversations" {
		return p, errHistoricalArtifactEvidence
	}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || p.Phase != "conversation-links-v1" || !p.Selected.Done || !historicalEventCursorValid(p.Selected, q) || (p.After.Scope == ([32]byte{})) != (p.After.Event == ([32]byte{})) {
		return p, errHistoricalArtifactEvidence
	}
	canonical, err := json.Marshal(p)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, wire) {
		return historicalConversationLinkProgress{}, errHistoricalArtifactEvidence
	}
	return p, nil
}

// This keyset reader never exposes its private context facts as result pages.
// The caller pins the job, authority and exact relation catalog for the frame.
func historicalConversationContextParts(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, after historicalConversationFactTokens) ([]historicalConversationFact, historicalConversationFactTokens, error) {
	var facts []historicalConversationFact
	next := after
	key, err := historicalConversationContextRoot(now, root, job.Scope)
	if err != nil {
		return nil, next, err
	}
	defer clear(key)
	rows, err := tx.Query(ctx, `SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_context_facts
 WHERE organization_id=$1 AND job_id=$2 AND (scope_token,event_token)>($3::bytea,$4::bytea)
 ORDER BY scope_token,event_token LIMIT 128`, job.Scope.Organization, job.Scope.Job, after.Scope[:], after.Event[:])
	if err != nil {
		return nil, next, err
	}
	defer rows.Close()
	for rows.Next() {
		var a, b, wire []byte
		var n uint32
		if err = rows.Scan(&a, &b, &n, &wire); err != nil {
			return nil, after, err
		}
		if len(a) != 32 || len(b) != 32 || n == 0 || n > job.Checkpoint || len(facts) >= 128 {
			return nil, after, errHistoricalArtifactEvidence
		}
		tokens := historicalConversationFactTokens{Scope: [32]byte(a), Event: [32]byte(b)}
		f, e := openHistoricalConversationFact(now, key, job.Scope, historicalConversationContextWindow(job), tokens, n, wire)
		if e != nil {
			return nil, after, e
		}
		facts = append(facts, f)
		next = tokens
	}
	if err = rows.Err(); err != nil {
		return nil, after, err
	}
	return facts, next, nil
}

func writeHistoricalConversationLinksTx(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, facts []historicalConversationFact) (int, error) {
	if tx == nil || len(facts) > 128 || job.Query.Family != "conversations" || job.State != "running" || job.Pages != 0 || job.Checkpoint == ^uint32(0) {
		return 0, errHistoricalArtifactEvidence
	}
	key, err := historicalConversationLinkRoot(now, root, job.Scope)
	if err != nil {
		return 0, err
	}
	defer clear(key)
	values := map[historicalConversationFactTokens]historicalConversationLink{}
	order := make([]historicalConversationFactTokens, 0, 128)
	for _, f := range facts {
		if !historicalConversationFactValid(f, historicalConversationContextWindow(job)) {
			return 0, errHistoricalArtifactEvidence
		}
		if f.Correlation == "" {
			continue
		}
		v := historicalConversationLink{historicalConversationScope{f.Device, f.Source, f.Tool, f.Provider}, f.Correlation, f.Conversation, f.Kind == "prompt" && f.Characters > 0}
		tokens, e := historicalConversationLinkTokens(key, v)
		if e != nil {
			return 0, e
		}
		if old, ok := values[tokens]; ok {
			v, e = mergeHistoricalConversationLink(old, v)
			if e != nil {
				return 0, e
			}
		} else {
			order = append(order, tokens)
		}
		values[tokens] = v
	}
	if len(order) == 0 {
		return 0, nil
	}
	scopes, events := make([][]byte, len(order)), make([][]byte, len(order))
	for i, k := range order {
		scopes[i] = k.Scope[:]
		events[i] = k.Event[:]
	}
	// Bound the index seeks before loading any encrypted values. OFFSET 0 keeps
	// the correlated lookup below the input cap even with stale table statistics.
	rows, err := tx.Query(ctx, `SELECT v.scope_token,v.event_token,v.checkpoint_index,v.fact_cipher
 FROM unnest($3::bytea[],$4::bytea[]) w(scope_token,event_token)
 JOIN LATERAL(SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_links
 WHERE organization_id=$1 AND job_id=$2 AND scope_token=w.scope_token AND event_token=w.event_token OFFSET 0)v ON true`, job.Scope.Organization, job.Scope.Job, scopes, events)
	if err != nil {
		return 0, err
	}
	oldLengths := map[historicalConversationFactTokens]int{}
	for rows.Next() {
		var a, b, wire []byte
		var n uint32
		if err = rows.Scan(&a, &b, &n, &wire); err != nil {
			rows.Close()
			return 0, err
		}
		if len(a) != 32 || len(b) != 32 || n == 0 || n > job.Checkpoint {
			rows.Close()
			return 0, errHistoricalArtifactEvidence
		}
		k := historicalConversationFactTokens{Scope: [32]byte(a), Event: [32]byte(b)}
		if _, ok := oldLengths[k]; ok {
			rows.Close()
			return 0, errHistoricalArtifactEvidence
		}
		partial, ok := values[k]
		if !ok {
			rows.Close()
			return 0, errHistoricalArtifactEvidence
		}
		v, e := openHistoricalConversationLink(now, key, job.Scope, k, n, wire)
		if e != nil {
			rows.Close()
			return 0, e
		}
		v, e = mergeHistoricalConversationLink(v, partial)
		if e != nil {
			rows.Close()
			return 0, e
		}
		values[k] = v
		oldLengths[k] = len(wire)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, err
	}
	ciphers := make([][]byte, len(order))
	var delta int64
	for i, k := range order {
		exact, wire, e := sealHistoricalConversationLink(now, key, job.Scope, job.Checkpoint+1, values[k])
		if e != nil || exact != k {
			return 0, errHistoricalArtifactEvidence
		}
		ciphers[i] = wire
		if n, ok := oldLengths[k]; ok {
			delta += int64(len(wire) - n)
		} else {
			delta += int64(len(wire) + historicalConversationFactCharge)
		}
	}
	if delta > job.Reserved-job.Used {
		return 0, errHistoricalJobQuota
	}
	changed, err := tx.Exec(ctx, `UPDATE public.historical_jobs SET used_bytes=used_bytes+$5
 WHERE organization_id=$1 AND job_id=$2 AND state='running' AND lease_id=$3 AND checkpoint_index=$4
 AND lease_until>clock_timestamp() AND expires_at>clock_timestamp() AND used_bytes+$5 BETWEEN 0 AND reserved_bytes`, job.Scope.Organization, job.Scope.Job, job.Lease, int64(job.Checkpoint), delta)
	if err != nil {
		return 0, err
	}
	if changed.RowsAffected() != 1 {
		return 0, errHistoricalArtifactEvidence
	}
	changed, err = tx.Exec(ctx, `INSERT INTO public.historical_conversation_links AS old(organization_id,job_id,scope_token,event_token,checkpoint_index,fact_cipher)
 SELECT $1::uuid,$2::uuid,w.scope_token,w.event_token,$5::bigint,w.fact_cipher FROM unnest($3::bytea[],$4::bytea[],$6::bytea[]) w(scope_token,event_token,fact_cipher)
 ON CONFLICT(organization_id,job_id,scope_token,event_token) DO UPDATE SET checkpoint_index=excluded.checkpoint_index,fact_cipher=excluded.fact_cipher
 WHERE old.checkpoint_index<$5`, job.Scope.Organization, job.Scope.Job, scopes, events, int64(job.Checkpoint+1), ciphers)
	if err != nil {
		return 0, err
	}
	if changed.RowsAffected() != int64(len(order)) {
		return 0, errHistoricalArtifactEvidence
	}
	return len(order), nil
}

func (s *historicalJobStore) advanceHistoricalConversationLinks(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalConversationScanWork, error) {
	var empty historicalConversationScanWork
	if s == nil || ring == nil {
		return empty, errHistoricalArtifactEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := s.beginAuthorizedFrame(ctx, claimed, role)
	if err != nil {
		return empty, err
	}
	defer rollbackReadmodelWork(tx)
	job, now, err := historicalFrameJob(ctx, tx, claimed)
	if err != nil {
		return empty, err
	}
	if job.Query.Family != "conversations" || job.Pages != 0 || job.Checkpoint == 0 {
		return empty, errHistoricalArtifactEvidence
	}
	present, err := lockHistoricalConversationLinks(ctx, tx)
	if err != nil {
		return empty, err
	}
	if !present {
		return empty, errHistoricalArtifactEvidence
	}
	ring.mu.RLock()
	defer ring.mu.RUnlock()
	root := ring.keys[job.Scope.KeyID]
	plain, err := openHistoricalArtifact(now, root, job.Scope, job.Request)
	if err != nil {
		return empty, err
	}
	_, q, err := decodeHistoricalRequest(now, job, plain)
	clear(plain)
	if err != nil {
		return empty, err
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	plain, err = openHistoricalArtifact(now, root, scope, job.Cursor)
	if err != nil {
		return empty, err
	}
	p, e := decodeHistoricalConversationLinkProgress(plain, q)
	if e != nil {
		previous, e := decodeHistoricalConversationContextProgress(plain, job, q)
		if e != nil || !previous.Done {
			clear(plain)
			return empty, errHistoricalArtifactEvidence
		}
		p = historicalConversationLinkProgress{Phase: "conversation-links-v1", Selected: previous.Selected}
	}
	clear(plain)
	if p.Done {
		return historicalConversationScanWork{ScanComplete: true}, nil
	}
	facts, next, err := historicalConversationContextParts(ctx, tx, job, now, root, p.After)
	if err != nil {
		return empty, err
	}
	stored, err := writeHistoricalConversationLinksTx(ctx, tx, job, now, root, facts)
	if err != nil {
		return empty, err
	}
	p.After = next
	p.Done = len(facts) < 128
	wire, err := json.Marshal(p)
	if err != nil {
		return empty, err
	}
	defer clear(wire)
	scope.Index = job.Checkpoint + 1
	checkpoint, err := sealHistoricalArtifact(now, root, scope, wire)
	if err != nil {
		return empty, err
	}
	if err = s.publishBatchTx(ctx, tx, job.Scope, job.Lease, historicalBatch{Checkpoint: job.Checkpoint, Cursor: checkpoint}); err != nil {
		return empty, err
	}
	changed, err := tx.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=least(expires_at,clock_timestamp()+interval '30 seconds')
 WHERE organization_id=$1 AND job_id=$2 AND state='running' AND lease_id=$3 AND expires_at>clock_timestamp()`, job.Scope.Organization, job.Scope.Job, job.Lease)
	if err != nil {
		return empty, err
	}
	if changed.RowsAffected() != 1 {
		return empty, errHistoricalArtifactEvidence
	}
	if err = tx.Commit(ctx); err != nil {
		return empty, err
	}
	return historicalConversationScanWork{Scanned: len(facts), Stored: stored, ScanComplete: p.Done}, nil
}
