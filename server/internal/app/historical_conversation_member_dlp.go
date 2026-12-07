package app

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Copied into each authenticated member, not looked up by a public event ID.
// The two expiries intentionally differ when an event matched several policies.
type historicalConversationMemberDLP struct {
	Until time.Time                             `json:"until"`
	Trace historicalConversationDLPTraceLocator `json:"trace"`
}

func (v historicalConversationMemberDLP) valid(eventAt time.Time) bool {
	return v.Until.Year() >= 1970 && v.Until.Year() <= 9999 && v.Until.Nanosecond()%1000 == 0 && v.Until.After(eventAt) && historicalConversationTraceValid(v.Trace, eventAt, v.Until)
}

// At most128 indexed marker lookups. Absence is later checked independently
// against the complete canonical DLP count in the per-group membership proof.
func readHistoricalConversationMemberDLP(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, q historicalQuery, items []historicalConversationResolvedFact) ([]*historicalConversationMemberDLP, error) {
	if tx == nil || len(items) > 128 || job.Checkpoint == 0 {
		return nil, errHistoricalArtifactEvidence
	}
	if e := requireHistoricalConversationDLPEvents(ctx, tx); e != nil {
		return nil, e
	}
	out := make([]*historicalConversationMemberDLP, len(items))
	if len(items) == 0 {
		return out, nil
	}
	scopes, events := make([][]byte, len(items)), make([][]byte, len(items))
	positions := make(map[historicalConversationFactTokens]int, len(items))
	for i, item := range items {
		k, e := historicalConversationTokens(now, root, job.Scope, item.Fact)
		if e != nil {
			return nil, e
		}
		if _, ok := positions[k]; ok {
			return nil, errHistoricalArtifactEvidence
		}
		positions[k] = i
		scopes[i], events[i] = k.Scope[:], k.Event[:]
	}
	rows, e := tx.Query(ctx, `SELECT v.scope_token,v.event_token,v.checkpoint_index,v.fact_cipher
 FROM unnest($3::bytea[],$4::bytea[])w(scope_token,event_token)
 JOIN LATERAL(SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_dlp_events
 WHERE organization_id=$1 AND job_id=$2 AND scope_token=w.scope_token AND event_token=w.event_token OFFSET 0)v ON true`, job.Scope.Organization, job.Scope.Job, scopes, events)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	seen := make(map[historicalConversationFactTokens]bool, len(items))
	for rows.Next() {
		var a, b, cipher []byte
		var n uint32
		if e = rows.Scan(&a, &b, &n, &cipher); e != nil {
			return nil, e
		}
		if len(a) != 32 || len(b) != 32 || n == 0 || n > job.Checkpoint {
			return nil, errHistoricalArtifactEvidence
		}
		k := historicalConversationFactTokens{Scope: [32]byte(a), Event: [32]byte(b)}
		i, ok := positions[k]
		if !ok || seen[k] {
			return nil, errHistoricalArtifactEvidence
		}
		seen[k] = true
		v, e := openHistoricalConversationDLPEvent(now, root, job.Scope, q, k, n, cipher)
		clear(cipher)
		if e != nil {
			return nil, e
		}
		f := items[i].Fact
		if v.Scope != (historicalConversationScope{f.Device, f.Source, f.Tool, f.Provider}) || v.Event.ID != f.ID || v.Event.Device != f.Device || !v.Event.At.Equal(f.At) || v.Key != items[i].InitialKey || v.Counted == items[i].AttachmentOnly {
			return nil, errHistoricalArtifactEvidence
		}
		if !v.Until.After(now) {
			continue
		}
		if v.Trace == nil {
			return nil, errHistoricalArtifactEvidence
		}
		out[i] = &historicalConversationMemberDLP{Until: v.Until.UTC(), Trace: *v.Trace}
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	return out, nil
}
