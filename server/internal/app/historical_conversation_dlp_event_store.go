package app

import (
	"context"
	"github.com/jackc/pgx/v5"
	"time"
)

func writeHistoricalConversationDLPEventsTx(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, q historicalQuery, associations []historicalConversationDLPAssociation) (int, error) {
	if tx == nil || len(associations) > 128 || job.State != "running" || job.Query.Family != "conversations" || job.Pages != 0 || job.Checkpoint == ^uint32(0) {
		return 0, errHistoricalArtifactEvidence
	}
	facts := make([]historicalConversationFact, 0, len(associations))
	selected := map[historicalConversationFactTokens]historicalConversationFact{}
	until := map[historicalConversationFactTokens]time.Time{}
	traces := map[historicalConversationFactTokens]historicalConversationDLPTraceLocator{}
	for _, a := range associations {
		f := a.Selected.Fact
		if !historicalConversationFactValid(f, q) || a.Link.Event != f.ID || a.Link.Device != f.Device || !a.Link.At.Equal(f.At) {
			return 0, errHistoricalArtifactEvidence
		}
		token, e := historicalConversationTokens(now, root, job.Scope, f)
		if e != nil || token != a.Selected.Tokens {
			return 0, errHistoricalArtifactEvidence
		}
		if !a.Until.After(now) {
			continue
		}
		trace := historicalConversationDLPTraceLocator{a.Link.ID, a.Link.DecisionAt.UTC(), a.Until.UTC()}
		if !historicalConversationTraceValid(trace, f.At, a.Until) {
			return 0, errHistoricalArtifactEvidence
		}
		if previous, ok := traces[token]; !ok || historicalConversationTraceBefore(trace, previous) {
			traces[token] = trace
		} else if previous.ID == trace.ID && previous.At.Equal(trace.At) && !previous.Until.Equal(trace.Until) {
			return 0, errHistoricalArtifactEvidence
		}
		if old, ok := selected[token]; ok {
			if old != f {
				return 0, errHistoricalArtifactEvidence
			}
		} else {
			selected[token] = f
			facts = append(facts, f)
		}
		if a.Until.After(until[token]) {
			until[token] = a.Until.UTC()
		}
	}
	resolved, err := resolveHistoricalConversationFacts(ctx, tx, job, now, root, facts)
	if err != nil {
		return 0, err
	}
	values := map[historicalConversationFactTokens]historicalConversationDLPEvent{}
	order := make([]historicalConversationFactTokens, 0, len(resolved))
	for _, item := range resolved {
		f := item.Fact
		token, e := historicalConversationTokens(now, root, job.Scope, f)
		if e != nil {
			return 0, e
		}
		v := historicalConversationDLPEvent{Scope: historicalConversationScope{f.Device, f.Source, f.Tool, f.Provider}, Event: historicalEventLocator{ID: f.ID, Device: f.Device, At: f.At.UTC()}, Key: item.InitialKey, Until: until[token], Counted: !item.AttachmentOnly}
		trace := traces[token]
		v.Trace = &trace
		if !historicalConversationDLPEventValid(v, q) {
			return 0, errHistoricalArtifactEvidence
		}
		values[token] = v
		order = append(order, token)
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
 JOIN LATERAL(SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_dlp_events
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
		v, e := openHistoricalConversationDLPEvent(now, root, job.Scope, q, k, n, wire)
		if e != nil {
			rows.Close()
			return 0, e
		}
		v, e = mergeHistoricalConversationDLPEvent(v, partial, q)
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
		exact, wire, e := sealHistoricalConversationDLPEvent(now, root, job.Scope, q, job.Checkpoint+1, values[k])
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
	changed, err = tx.Exec(ctx, `INSERT INTO public.historical_conversation_dlp_events AS old(organization_id,job_id,scope_token,event_token,checkpoint_index,fact_cipher)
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
