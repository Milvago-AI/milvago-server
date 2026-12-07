package app

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// Event tokens intentionally do not depend on tool/provider: a DLP association
// supplies an event locator, not an authority to guess the selected scope.
func historicalConversationEventToken(now time.Time, root []byte, job historicalArtifactContext, at historicalEventLocator) ([32]byte, error) {
	var token [32]byte
	if len(root) != 32 || job.Purpose != "request" || job.Index != 0 || job.limit(now) == 0 || !historicalSourceUUID(at.ID) || !historicalSourceUUID(at.Device) || at.At.Year() < 1970 || at.At.Year() > 9999 || at.At.Nanosecond()%1000 != 0 {
		return token, errHistoricalArtifactEvidence
	}
	context, err := json.Marshal(job)
	if err != nil {
		return token, err
	}
	key, err := hkdf.Key(sha256.New, root, nil, "milvago/history/conversation-source-index/v1\x00"+string(context), 32)
	if err != nil {
		return token, err
	}
	defer clear(key)
	at.At = at.At.UTC()
	wire, err := json.Marshal(at)
	if err != nil {
		return token, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("event\x00"))
	mac.Write(wire)
	mac.Sum(token[:0])
	return token, nil
}

type historicalConversationSelectedEvent struct {
	Tokens historicalConversationFactTokens
	Fact   historicalConversationFact
}

func historicalConversationSelectedEvents(ctx context.Context, tx pgx.Tx, job historicalJob, root []byte, locators []historicalEventLocator) (map[[32]byte]historicalConversationSelectedEvent, error) {
	if tx == nil || job.State != "running" || job.Query.Family != "conversations" || len(locators) > 128 {
		return nil, errHistoricalArtifactEvidence
	}
	job, now, err := historicalFrameJob(ctx, tx, job)
	if err != nil {
		return nil, err
	}
	wire, err := openHistoricalArtifact(now, root, job.Scope, job.Request)
	if err != nil {
		return nil, err
	}
	_, q, err := decodeHistoricalRequest(now, job, wire)
	clear(wire)
	if err != nil {
		return nil, err
	}
	// An absent key means unselected only after the original selection is complete.
	if _, e := historicalConversationSelectedCompletion(now, root, job, q); e != nil {
		scope := job.Scope
		scope.Purpose, scope.Index = "cursor", job.Checkpoint
		wire, e = openHistoricalArtifact(now, root, scope, job.Cursor)
		if e != nil {
			return nil, e
		}
		_, e = decodeHistoricalConversationLinksCompletion(wire, q)
		clear(wire)
		if e != nil {
			return nil, e
		}
	}
	if err := requireHistoricalConversationFacts(ctx, tx); err != nil {
		return nil, err
	}
	wanted := map[[32]byte]historicalEventLocator{}
	keys := make([][]byte, 0, len(locators))
	for _, at := range locators {
		token, err := historicalConversationEventToken(now, root, job.Scope, at)
		if err != nil {
			return nil, err
		}
		if _, ok := wanted[token]; !ok {
			keys = append(keys, token[:])
			wanted[token] = at
		}
	}
	result := map[[32]byte]historicalConversationSelectedEvent{}
	if len(keys) == 0 {
		return result, nil
	}
	rows, err := tx.Query(ctx, `SELECT f.scope_token,f.event_token,f.checkpoint_index,f.fact_cipher
 FROM unnest($3::bytea[]) w(event_token) JOIN LATERAL(
 SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_facts
 WHERE organization_id=$1 AND job_id=$2 AND event_token=w.event_token OFFSET 0)f ON true`, job.Scope.Organization, job.Scope.Job, keys)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a, b, wire []byte
		var n uint32
		if err = rows.Scan(&a, &b, &n, &wire); err != nil {
			return nil, err
		}
		if len(a) != 32 || len(b) != 32 || n == 0 || n > job.Checkpoint || len(result) >= 128 {
			return nil, errHistoricalArtifactEvidence
		}
		tokens := historicalConversationFactTokens{Scope: [32]byte(a), Event: [32]byte(b)}
		at, ok := wanted[tokens.Event]
		if !ok {
			return nil, errHistoricalArtifactEvidence
		}
		if _, ok = result[tokens.Event]; ok {
			return nil, errHistoricalArtifactEvidence
		}
		f, e := openHistoricalConversationFact(now, root, job.Scope, q, tokens, n, wire)
		if e != nil {
			return nil, e
		}
		if f.ID != at.ID || f.Device != at.Device || !f.At.Equal(at.At) {
			return nil, errHistoricalArtifactEvidence
		}
		result[tokens.Event] = historicalConversationSelectedEvent{tokens, f}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}
