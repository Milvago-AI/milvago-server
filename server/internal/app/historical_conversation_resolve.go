package app

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

type historicalConversationResolvedFact struct {
	Fact           historicalConversationFact
	ScopeToken     [32]byte
	InitialKey     string
	AttachmentOnly bool
}

func normalizeHistoricalConversationFact(f historicalConversationFact, link *historicalConversationLink) (string, bool, error) {
	scope := historicalConversationScope{f.Device, f.Source, f.Tool, f.Provider}
	if !scope.valid() || !historicalSourceUUID(f.ID) || (f.Conversation != "" && !historicalQueryText(f.Conversation, 200)) || (f.Correlation != "" && !historicalQueryText(f.Correlation, 200)) {
		return "", false, errHistoricalArtifactEvidence
	}
	if f.Correlation == "" {
		if link != nil {
			return "", false, errHistoricalArtifactEvidence
		}
	} else if link == nil || !link.valid() || link.Scope != scope || link.Correlation != f.Correlation {
		return "", false, errHistoricalArtifactEvidence
	}
	key := "event:" + f.ID
	if f.Correlation != "" {
		key = "corr:" + f.Correlation
	}
	if link != nil && link.Conversation != "" {
		key = "conv:" + link.Conversation
	}
	if f.Conversation != "" {
		key = "conv:" + f.Conversation
	}
	attachment := f.Kind == "prompt" && f.Characters == 0 && link != nil && link.PositivePrompt
	return key, attachment, nil
}

// Resolve only an already bounded, authenticated context frame. No mutable
// global projection participates: every link belongs to this job's snapshot.
// Publication must independently enforce current authority and retention.
func resolveHistoricalConversationFacts(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, facts []historicalConversationFact) ([]historicalConversationResolvedFact, error) {
	if tx == nil || len(facts) > 128 || job.State != "running" || job.Query.Family != "conversations" || job.Pages != 0 || job.Checkpoint == 0 {
		return nil, errHistoricalArtifactEvidence
	}
	request, err := openHistoricalArtifact(now, root, job.Scope, job.Request)
	if err != nil {
		return nil, err
	}
	_, q, err := decodeHistoricalRequest(now, job, request)
	clear(request)
	if err != nil {
		return nil, err
	}
	cursorScope := job.Scope
	cursorScope.Purpose, cursorScope.Index = "cursor", job.Checkpoint
	wire, err := openHistoricalArtifact(now, root, cursorScope, job.Cursor)
	if err != nil {
		return nil, err
	}
	_, err = decodeHistoricalConversationLinksCompletion(wire, q)
	clear(wire)
	if err != nil {
		return nil, errHistoricalArtifactEvidence
	}
	key, err := historicalConversationLinkRoot(now, root, job.Scope)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	requested := map[historicalConversationFactTokens]bool{}
	order := make([]historicalConversationFactTokens, 0, 128)
	for _, f := range facts {
		if !historicalConversationFactValid(f, historicalConversationContextWindow(job)) {
			return nil, errHistoricalArtifactEvidence
		}
		if f.Correlation == "" {
			continue
		}
		v := historicalConversationLink{Scope: historicalConversationScope{f.Device, f.Source, f.Tool, f.Provider}, Correlation: f.Correlation}
		tokens, e := historicalConversationLinkTokens(key, v)
		if e != nil {
			return nil, e
		}
		if !requested[tokens] {
			requested[tokens] = true
			order = append(order, tokens)
		}
	}
	links := map[historicalConversationFactTokens]historicalConversationLink{}
	if len(order) > 0 {
		scopes, events := make([][]byte, len(order)), make([][]byte, len(order))
		for i, k := range order {
			scopes[i] = k.Scope[:]
			events[i] = k.Event[:]
		}
		rows, e := tx.Query(ctx, `SELECT v.scope_token,v.event_token,v.checkpoint_index,v.fact_cipher
 FROM unnest($3::bytea[],$4::bytea[]) w(scope_token,event_token)
 JOIN LATERAL(SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_links
 WHERE organization_id=$1 AND job_id=$2 AND scope_token=w.scope_token AND event_token=w.event_token OFFSET 0)v ON true`, job.Scope.Organization, job.Scope.Job, scopes, events)
		if e != nil {
			return nil, e
		}
		for rows.Next() {
			var a, b, wire []byte
			var n uint32
			if e = rows.Scan(&a, &b, &n, &wire); e != nil {
				rows.Close()
				return nil, e
			}
			if len(a) != 32 || len(b) != 32 || n == 0 || n > job.Checkpoint || len(links) >= 128 {
				rows.Close()
				return nil, errHistoricalArtifactEvidence
			}
			tokens := historicalConversationFactTokens{Scope: [32]byte(a), Event: [32]byte(b)}
			if _, ok := links[tokens]; ok || !requested[tokens] {
				rows.Close()
				return nil, errHistoricalArtifactEvidence
			}
			link, e := openHistoricalConversationLink(now, key, job.Scope, tokens, n, wire)
			if e != nil {
				rows.Close()
				return nil, e
			}
			links[tokens] = link
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return nil, e
		}
		if len(links) != len(order) {
			return nil, errHistoricalArtifactEvidence
		}
	}
	resolved := make([]historicalConversationResolvedFact, 0, len(facts))
	for _, f := range facts {
		var link *historicalConversationLink
		if f.Correlation != "" {
			v := historicalConversationLink{Scope: historicalConversationScope{f.Device, f.Source, f.Tool, f.Provider}, Correlation: f.Correlation}
			tokens, e := historicalConversationLinkTokens(key, v)
			if e != nil {
				return nil, e
			}
			v = links[tokens]
			link = &v
		}
		initial, attachment, e := normalizeHistoricalConversationFact(f, link)
		if e != nil {
			return nil, e
		}
		tokens, e := historicalConversationTokens(now, root, job.Scope, f)
		if e != nil {
			return nil, e
		}
		resolved = append(resolved, historicalConversationResolvedFact{f, tokens.Scope, initial, attachment})
	}
	return resolved, nil
}
