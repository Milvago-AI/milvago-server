package app

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/jackc/pgx/v5"
	"time"
)

type historicalConversationDLPRollupProgress struct {
	Phase    string                           `json:"phase"`
	Selected historicalEventCursor            `json:"selected"`
	After    historicalConversationFactTokens `json:"after"`
	Done     bool                             `json:"done"`
}

func decodeHistoricalConversationDLPRollupProgress(wire []byte, q historicalQuery) (historicalConversationDLPRollupProgress, error) {
	var p historicalConversationDLPRollupProgress
	if len(wire) == 0 || len(wire) > 8192 || q.Family != "conversations" {
		return p, errHistoricalArtifactEvidence
	}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || p.Phase != "conversation-dlp-rollup-v1" || !p.Selected.Done || !historicalEventCursorValid(p.Selected, q) || (p.After.Scope == ([32]byte{})) != (p.After.Event == ([32]byte{})) {
		return p, errHistoricalArtifactEvidence
	}
	canonical, err := json.Marshal(p)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, wire) {
		return historicalConversationDLPRollupProgress{}, errHistoricalArtifactEvidence
	}
	return p, nil
}

func writeHistoricalConversationDLPRollupTx(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, q historicalQuery, markers []historicalConversationDLPEvent) (int, error) {
	if tx == nil || len(markers) > 128 || job.State != "running" || job.Query.Family != "conversations" || job.Pages != 0 || job.Checkpoint == ^uint32(0) {
		return 0, errHistoricalArtifactEvidence
	}
	key, err := historicalConversationRawGroupRoot(now, root, job.Scope)
	if err != nil {
		return 0, err
	}
	defer clear(key)
	type increment struct {
		n     int64
		until time.Time
		scope historicalConversationScope
		key   string
	}
	increments := map[historicalConversationFactTokens]increment{}
	order := make([]historicalConversationFactTokens, 0, 128)
	seen := map[historicalConversationFactTokens]bool{}
	for _, v := range markers {
		if !historicalConversationDLPEventValid(v, q) {
			return 0, errHistoricalArtifactEvidence
		}
		event, e := historicalConversationIdentityTokens(now, root, job.Scope, v.Scope, v.Event)
		if e != nil || seen[event] {
			return 0, errHistoricalArtifactEvidence
		}
		seen[event] = true
		if !v.Counted || !v.Until.After(now) {
			continue
		}
		token, e := historicalConversationRawGroupAddress(key, v.Scope, v.Key)
		if e != nil {
			return 0, e
		}
		x, ok := increments[token]
		if !ok {
			order = append(order, token)
			x = increment{scope: v.Scope, key: v.Key}
		} else if x.scope != v.Scope || x.key != v.Key {
			return 0, errHistoricalArtifactEvidence
		}
		x.n++
		if x.until.IsZero() || v.Until.Before(x.until) {
			x.until = v.Until
		}
		increments[token] = x
	}
	if len(order) == 0 {
		return 0, nil
	}
	scopes, events := make([][]byte, len(order)), make([][]byte, len(order))
	for i, k := range order {
		scopes[i] = k.Scope[:]
		events[i] = k.Event[:]
	}
	rows, err := tx.Query(ctx, `SELECT v.scope_token,v.event_token,v.checkpoint_index,v.fact_cipher
 FROM unnest($3::bytea[],$4::bytea[]) w(scope_token,event_token)
 JOIN LATERAL(SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_counts
 WHERE organization_id=$1 AND job_id=$2 AND scope_token=w.scope_token AND event_token=w.event_token OFFSET 0)v ON true`, job.Scope.Organization, job.Scope.Job, scopes, events)
	if err != nil {
		return 0, err
	}
	values := map[historicalConversationFactTokens]historicalConversationCounts{}
	lengths := map[historicalConversationFactTokens]int{}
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
		x, ok := increments[k]
		_, duplicate := values[k]
		v, e := openHistoricalConversationCounts(now, root, job.Scope, q, k, n, wire)
		if e != nil || !ok || duplicate || v.Scope != x.scope || v.Key != x.key || x.n > v.Counted-v.DLPEvents {
			rows.Close()
			return 0, errHistoricalArtifactEvidence
		}
		v.DLPEvents += x.n
		if v.DLPValidUntil.IsZero() || x.until.Before(v.DLPValidUntil) {
			v.DLPValidUntil = x.until
		}
		if !historicalConversationCountsValid(v, q) {
			rows.Close()
			return 0, errHistoricalArtifactEvidence
		}
		values[k] = v
		lengths[k] = len(wire)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, err
	}
	if len(values) != len(order) {
		return 0, errHistoricalArtifactEvidence
	}
	ciphers := make([][]byte, len(order))
	var delta int64
	for i, k := range order {
		exact, wire, e := sealHistoricalConversationCounts(now, root, job.Scope, q, job.Checkpoint+1, values[k])
		if e != nil || exact != k {
			return 0, errHistoricalArtifactEvidence
		}
		ciphers[i] = wire
		delta += int64(len(wire) - lengths[k])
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
	changed, err = tx.Exec(ctx, `UPDATE public.historical_conversation_counts old SET checkpoint_index=$5,fact_cipher=w.fact_cipher
 FROM unnest($3::bytea[],$4::bytea[],$6::bytea[]) w(scope_token,event_token,fact_cipher)
 WHERE old.organization_id=$1 AND old.job_id=$2 AND old.scope_token=w.scope_token AND old.event_token=w.event_token AND old.checkpoint_index<$5`, job.Scope.Organization, job.Scope.Job, scopes, events, int64(job.Checkpoint+1), ciphers)
	if err != nil {
		return 0, err
	}
	if changed.RowsAffected() != int64(len(order)) {
		return 0, errHistoricalArtifactEvidence
	}
	return len(order), nil
}

// A caller must rebuild or refuse an aggregate once any counted evidence expires.
// Returning zero would silently discard the other still-valid events.
func historicalConversationDLPCountCurrent(v historicalConversationCounts, now time.Time) bool {
	return v.DLPEvents == 0 && v.DLPValidUntil.IsZero() || v.DLPEvents > 0 && v.DLPValidUntil.After(now)
}

func (s *historicalJobStore) advanceHistoricalConversationDLPRollup(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalConversationScanWork, error) {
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
	present, err := lockHistoricalConversationDLPEvents(ctx, tx)
	if err != nil {
		return empty, err
	}
	if !present {
		return empty, errHistoricalArtifactEvidence
	}
	if present, err = lockHistoricalConversationCounts(ctx, tx); err != nil || !present {
		if err != nil {
			return empty, err
		}
		return empty, errHistoricalArtifactEvidence
	}
	ring.mu.RLock()
	defer ring.mu.RUnlock()
	root := ring.keys[job.Scope.KeyID]
	wire, err := openHistoricalArtifact(now, root, job.Scope, job.Request)
	if err != nil {
		return empty, err
	}
	_, q, err := decodeHistoricalRequest(now, job, wire)
	clear(wire)
	if err != nil {
		return empty, err
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	wire, err = openHistoricalArtifact(now, root, scope, job.Cursor)
	if err != nil {
		return empty, err
	}
	p, e := decodeHistoricalConversationDLPRollupProgress(wire, q)
	if e != nil {
		previous, e := decodeHistoricalConversationDLPProgress(wire, q)
		if e != nil || !previous.Source.Done {
			clear(wire)
			return empty, errHistoricalArtifactEvidence
		}
		p = historicalConversationDLPRollupProgress{Phase: "conversation-dlp-rollup-v1", Selected: previous.Selected}
	}
	clear(wire)
	if p.Done {
		return historicalConversationScanWork{ScanComplete: true}, nil
	}
	facts, next, err := historicalConversationDLPEventParts(ctx, tx, job, now, root, q, p.After)
	if err != nil {
		return empty, err
	}
	stored, err := writeHistoricalConversationDLPRollupTx(ctx, tx, job, now, root, q, facts)
	if err != nil {
		return empty, err
	}
	p.After, p.Done = next, len(facts) < 128
	wire, err = json.Marshal(p)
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
	changed, err := tx.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=least(expires_at,clock_timestamp()+interval '30 seconds') WHERE organization_id=$1 AND job_id=$2 AND state='running' AND lease_id=$3 AND expires_at>clock_timestamp()`, job.Scope.Organization, job.Scope.Job, job.Lease)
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

func historicalConversationDLPEventParts(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, q historicalQuery, after historicalConversationFactTokens) ([]historicalConversationDLPEvent, historicalConversationFactTokens, error) {
	var facts []historicalConversationDLPEvent
	next := after
	rows, err := tx.Query(ctx, `SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_dlp_events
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
		f, e := openHistoricalConversationDLPEvent(now, root, job.Scope, q, tokens, n, wire)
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
