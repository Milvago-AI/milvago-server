package app

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

type historicalConversationRawGroupProgress struct {
	Phase    string                           `json:"phase"`
	Selected historicalEventCursor            `json:"selected"`
	After    historicalConversationFactTokens `json:"after"`
	Done     bool                             `json:"done"`
}

func decodeHistoricalConversationRawGroupProgress(wire []byte, q historicalQuery) (historicalConversationRawGroupProgress, error) {
	var p historicalConversationRawGroupProgress
	if len(wire) == 0 || len(wire) > 8192 || q.Family != "conversations" {
		return p, errHistoricalArtifactEvidence
	}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || p.Phase != "conversation-raw-groups-v1" || !p.Selected.Done || !historicalEventCursorValid(p.Selected, q) || (p.After.Scope == ([32]byte{})) != (p.After.Event == ([32]byte{})) {
		return p, errHistoricalArtifactEvidence
	}
	canonical, err := json.Marshal(p)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, wire) {
		return historicalConversationRawGroupProgress{}, errHistoricalArtifactEvidence
	}
	return p, nil
}

func writeHistoricalConversationRawGroupsTx(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, facts []historicalConversationResolvedFact) (int, error) {
	if tx == nil || len(facts) > 128 || job.Query.Family != "conversations" || job.State != "running" || job.Pages != 0 || job.Checkpoint == ^uint32(0) {
		return 0, errHistoricalArtifactEvidence
	}
	key, err := historicalConversationRawGroupRoot(now, root, job.Scope)
	if err != nil {
		return 0, err
	}
	defer clear(key)
	values := map[historicalConversationFactTokens]historicalConversationRawGroup{}
	order := make([]historicalConversationFactTokens, 0, 128)
	for _, item := range facts {
		f := item.Fact
		if !historicalConversationFactValid(f, historicalConversationContextWindow(job)) {
			return 0, errHistoricalArtifactEvidence
		}
		expected, attachment, e := normalizeHistoricalConversationFact(f, nil)
		// Correlated facts were resolved from the complete encrypted link map by
		// the caller. Uncorrelated facts can be checked without consulting it again.
		if f.Correlation == "" && (e != nil || expected != item.InitialKey || attachment != item.AttachmentOnly) {
			return 0, errHistoricalArtifactEvidence
		}
		v := historicalConversationRawGroup{Scope: historicalConversationScope{f.Device, f.Source, f.Tool, f.Provider}, ScopeToken: item.ScopeToken, Key: item.InitialKey, FirstAt: f.At, HasMessages: (f.Kind == "prompt" || f.Kind == "response") && !item.AttachmentOnly}
		tokens, e := historicalConversationRawGroupTokens(key, v)
		if e != nil {
			return 0, e
		}
		v.ScopeToken = tokens.Scope
		if old, ok := values[tokens]; ok {
			v, e = mergeHistoricalConversationRawGroup(old, v)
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
 JOIN LATERAL(SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_raw_groups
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
		v, e := openHistoricalConversationRawGroup(now, key, job.Scope, k, n, wire)
		if e != nil {
			rows.Close()
			return 0, e
		}
		v, e = mergeHistoricalConversationRawGroup(v, partial)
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
		exact, wire, e := sealHistoricalConversationRawGroup(now, key, job.Scope, job.Checkpoint+1, values[k])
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
	changed, err = tx.Exec(ctx, `INSERT INTO public.historical_conversation_raw_groups AS old(organization_id,job_id,scope_token,event_token,checkpoint_index,fact_cipher)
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

func (s *historicalJobStore) advanceHistoricalConversationRawGroups(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalConversationScanWork, error) {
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
	present, err := lockHistoricalConversationRawGroups(ctx, tx)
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
	p, e := decodeHistoricalConversationRawGroupProgress(plain, q)
	if e != nil {
		previous, e := decodeHistoricalConversationLinkProgress(plain, q)
		if e != nil || !previous.Done {
			clear(plain)
			return empty, errHistoricalArtifactEvidence
		}
		p = historicalConversationRawGroupProgress{Phase: "conversation-raw-groups-v1", Selected: previous.Selected}
	}
	clear(plain)
	if p.Done {
		return historicalConversationScanWork{ScanComplete: true}, nil
	}
	facts, next, err := historicalConversationContextParts(ctx, tx, job, now, root, p.After)
	if err != nil {
		return empty, err
	}
	resolved, err := resolveHistoricalConversationFacts(ctx, tx, job, now, root, facts)
	if err != nil {
		return empty, err
	}
	stored, err := writeHistoricalConversationRawGroupsTx(ctx, tx, job, now, root, resolved)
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

func decodeHistoricalConversationLinksCompletion(wire []byte, q historicalQuery) (historicalEventCursor, error) {
	if p, e := decodeHistoricalConversationLinkProgress(wire, q); e == nil && p.Done {
		return p.Selected, nil
	}
	if p, e := decodeHistoricalConversationRawGroupProgress(wire, q); e == nil {
		return p.Selected, nil
	}
	if p, e := decodeHistoricalConversationCountsProgress(wire, q); e == nil {
		return p.Selected, nil
	}
	if p, e := decodeHistoricalConversationDLPProgress(wire, q); e == nil {
		return p.Selected, nil
	}
	if p, e := decodeHistoricalConversationDLPRollupProgress(wire, q); e == nil {
		return p.Selected, nil
	}
	if p, e := decodeHistoricalConversationSortProgress(wire, q); e == nil {
		return p.Selected, nil
	}
	if p, e := decodeHistoricalConversationAliasProgress(wire, q); e == nil {
		return p.Selected, nil
	}
	if p, e := decodeHistoricalConversationCanonicalProgress(wire, q); e == nil {
		return p.Selected, nil
	}
	if p, e := decodeHistoricalConversationOutputSortProgress(wire, q); e == nil {
		return p.Selected, nil
	}
	if p, e := decodeHistoricalConversationMemberProgress(wire, q); e == nil {
		return p.Selected, nil
	}
	return historicalEventCursor{}, errHistoricalArtifactEvidence
}
