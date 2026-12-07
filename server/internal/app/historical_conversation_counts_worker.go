package app

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

type historicalConversationCountsProgress struct {
	Phase    string                           `json:"phase"`
	Selected historicalEventCursor            `json:"selected"`
	After    historicalConversationFactTokens `json:"after"`
	Done     bool                             `json:"done"`
}

func decodeHistoricalConversationCountsProgress(wire []byte, q historicalQuery) (historicalConversationCountsProgress, error) {
	var p historicalConversationCountsProgress
	if len(wire) == 0 || len(wire) > 8192 || q.Family != "conversations" {
		return p, errHistoricalArtifactEvidence
	}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || p.Phase != "conversation-counts-v1" || !p.Selected.Done || !historicalEventCursorValid(p.Selected, q) || (p.After.Scope == ([32]byte{})) != (p.After.Event == ([32]byte{})) {
		return p, errHistoricalArtifactEvidence
	}
	canonical, err := json.Marshal(p)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, wire) {
		return historicalConversationCountsProgress{}, errHistoricalArtifactEvidence
	}
	return p, nil
}

func writeHistoricalConversationCountsTx(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, q historicalQuery, facts []historicalConversationResolvedFact) (int, error) {
	if tx == nil || len(facts) > 128 || job.Query.Family != "conversations" || job.State != "running" || job.Pages != 0 || job.Checkpoint == ^uint32(0) {
		return 0, errHistoricalArtifactEvidence
	}
	key, err := historicalConversationRawGroupRoot(now, root, job.Scope)
	if err != nil {
		return 0, err
	}
	defer clear(key)
	values := map[historicalConversationFactTokens]historicalConversationCounts{}
	order := make([]historicalConversationFactTokens, 0, 128)
	seen := map[historicalConversationFactTokens]bool{}
	for _, item := range facts {
		f := item.Fact
		if !historicalConversationFactValid(f, q) {
			return 0, errHistoricalArtifactEvidence
		}
		event, e := historicalConversationTokens(now, root, job.Scope, f)
		if e != nil || seen[event] {
			return 0, errHistoricalArtifactEvidence
		}
		seen[event] = true
		tokens, e := historicalConversationRawGroupAddress(key, historicalConversationScope{f.Device, f.Source, f.Tool, f.Provider}, item.InitialKey)
		if e != nil {
			return 0, e
		}
		v := historicalConversationCountsFromFact(item, tokens.Scope)
		if !historicalConversationCountsValid(v, q) {
			return 0, errHistoricalArtifactEvidence
		}
		if old, ok := values[tokens]; ok {
			v, e = mergeHistoricalConversationCounts(old, v, q)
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
	// A selected key must already exist in the completed context aggregation.
	rawRows, e := tx.Query(ctx, `SELECT v.scope_token,v.event_token,v.checkpoint_index,v.fact_cipher
 FROM unnest($3::bytea[],$4::bytea[]) w(scope_token,event_token)
 JOIN LATERAL(SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_raw_groups
 WHERE organization_id=$1 AND job_id=$2 AND scope_token=w.scope_token AND event_token=w.event_token OFFSET 0)v ON true`, job.Scope.Organization, job.Scope.Job, scopes, events)
	if e != nil {
		return 0, e
	}
	rawSeen := map[historicalConversationFactTokens]bool{}
	for rawRows.Next() {
		var a, b, wire []byte
		var n uint32
		if e = rawRows.Scan(&a, &b, &n, &wire); e != nil {
			rawRows.Close()
			return 0, e
		}
		if len(a) != 32 || len(b) != 32 || n == 0 || n > job.Checkpoint {
			rawRows.Close()
			return 0, errHistoricalArtifactEvidence
		}
		k := historicalConversationFactTokens{Scope: [32]byte(a), Event: [32]byte(b)}
		raw, openErr := openHistoricalConversationRawGroup(now, key, job.Scope, k, n, wire)
		v, ok := values[k]
		if openErr != nil || !ok || rawSeen[k] || raw.Scope != v.Scope || raw.Key != v.Key {
			rawRows.Close()
			return 0, errHistoricalArtifactEvidence
		}
		rawSeen[k] = true
	}
	e = rawRows.Err()
	rawRows.Close()
	if e != nil {
		return 0, e
	}
	if len(rawSeen) != len(order) {
		return 0, errHistoricalArtifactEvidence
	}
	// Bound the index seeks before loading any encrypted values. OFFSET 0 keeps
	// the correlated lookup below the input cap even with stale table statistics.
	rows, err := tx.Query(ctx, `SELECT v.scope_token,v.event_token,v.checkpoint_index,v.fact_cipher
 FROM unnest($3::bytea[],$4::bytea[]) w(scope_token,event_token)
 JOIN LATERAL(SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_counts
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
		v, e := openHistoricalConversationCounts(now, root, job.Scope, q, k, n, wire)
		if e != nil {
			rows.Close()
			return 0, e
		}
		v, e = mergeHistoricalConversationCounts(v, partial, q)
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
		exact, wire, e := sealHistoricalConversationCounts(now, root, job.Scope, q, job.Checkpoint+1, values[k])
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
	changed, err = tx.Exec(ctx, `INSERT INTO public.historical_conversation_counts AS old(organization_id,job_id,scope_token,event_token,checkpoint_index,fact_cipher)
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

func (s *historicalJobStore) advanceHistoricalConversationCounts(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalConversationScanWork, error) {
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
	present, err := lockHistoricalConversationCounts(ctx, tx)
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
	p, e := decodeHistoricalConversationCountsProgress(plain, q)
	if e != nil {
		previous, e := decodeHistoricalConversationRawGroupProgress(plain, q)
		if e != nil || !previous.Done {
			clear(plain)
			return empty, errHistoricalArtifactEvidence
		}
		p = historicalConversationCountsProgress{Phase: "conversation-counts-v1", Selected: previous.Selected}
	}
	clear(plain)
	if p.Done {
		return historicalConversationScanWork{ScanComplete: true}, nil
	}
	facts, next, err := historicalConversationSelectedParts(ctx, tx, job, now, root, q, p.After)
	if err != nil {
		return empty, err
	}
	resolved, err := resolveHistoricalConversationFacts(ctx, tx, job, now, root, facts)
	if err != nil {
		return empty, err
	}
	stored, err := writeHistoricalConversationCountsTx(ctx, tx, job, now, root, q, resolved)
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

func historicalConversationSelectedParts(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, q historicalQuery, after historicalConversationFactTokens) ([]historicalConversationFact, historicalConversationFactTokens, error) {
	var facts []historicalConversationFact
	next := after
	rows, err := tx.Query(ctx, `SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_facts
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
		f, e := openHistoricalConversationFact(now, root, job.Scope, q, tokens, n, wire)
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
