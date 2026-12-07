package app

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/jackc/pgx/v5"
	"time"
)

const historicalConversationFactCharge = 128

type historicalConversationScanCursor struct {
	Phase  string                `json:"phase"`
	Source historicalEventCursor `json:"source"`
}
type historicalConversationScanWork struct {
	Scanned, Stored int
	ScanComplete    bool
}

func decodeHistoricalConversationScanCursor(wire []byte, q historicalQuery) (historicalConversationScanCursor, error) {
	var cursor historicalConversationScanCursor
	if q.Family != "conversations" || len(wire) == 0 || len(wire) > 8192 {
		return cursor, errHistoricalArtifactEvidence
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&cursor) != nil || cursor.Phase != "conversation-source-v1" || cursor.Source.Day.IsZero() || !historicalEventCursorValid(cursor.Source, q) {
		return historicalConversationScanCursor{}, errHistoricalArtifactEvidence
	}
	canonical, err := json.Marshal(cursor)
	defer clear(canonical)
	if err != nil || !bytes.Equal(wire, canonical) {
		return historicalConversationScanCursor{}, errHistoricalArtifactEvidence
	}
	return cursor, nil
}

func insertHistoricalConversationFactsTx(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, q historicalQuery, facts []historicalConversationFact) error {
	return insertHistoricalConversationFactsIntoTx(ctx, tx, job, now, root, q, facts, "public.historical_conversation_facts")
}

func insertHistoricalConversationFactsIntoTx(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, q historicalQuery, facts []historicalConversationFact, table string) error {
	if table != "public.historical_conversation_facts" && table != "public.historical_conversation_context_facts" {
		return errHistoricalArtifactEvidence
	}
	if tx == nil || len(facts) > 128 || job.State != "running" || job.Query.Family != "conversations" || job.Pages != 0 || job.Checkpoint == ^uint32(0) {
		return errHistoricalArtifactEvidence
	}
	if len(facts) == 0 {
		return nil
	}
	scopes, events, ciphers := make([][]byte, len(facts)), make([][]byte, len(facts)), make([][]byte, len(facts))
	var added int64
	seen := map[historicalConversationFactTokens]bool{}
	for i, f := range facts {
		tokens, wire, err := sealHistoricalConversationFact(now, root, job.Scope, q, job.Checkpoint+1, f)
		if err != nil {
			return err
		}
		if seen[tokens] {
			return errHistoricalArtifactEvidence
		}
		seen[tokens] = true
		scopes[i] = append([]byte(nil), tokens.Scope[:]...)
		events[i] = append([]byte(nil), tokens.Event[:]...)
		ciphers[i] = wire
		added += int64(len(wire) + historicalConversationFactCharge)
	}
	if added > job.Reserved-job.Used {
		return errHistoricalJobQuota
	}
	changed, err := tx.Exec(ctx, `UPDATE public.historical_jobs SET used_bytes=used_bytes+$5
 WHERE organization_id=$1 AND job_id=$2 AND state='running' AND lease_id=$3 AND checkpoint_index=$4
 AND lease_until>clock_timestamp() AND expires_at>clock_timestamp() AND used_bytes+$5<=reserved_bytes`, job.Scope.Organization, job.Scope.Job, job.Lease, int64(job.Checkpoint), added)
	if err != nil {
		return err
	}
	if changed.RowsAffected() != 1 {
		return errHistoricalArtifactEvidence
	}
	changed, err = tx.Exec(ctx, `INSERT INTO `+table+`
 (organization_id,job_id,scope_token,event_token,checkpoint_index,fact_cipher)
 SELECT $1::uuid,$2::uuid,w.scope_token,w.event_token,$5::bigint,w.fact_cipher FROM unnest($3::bytea[],$4::bytea[],$6::bytea[]) w(scope_token,event_token,fact_cipher)`, job.Scope.Organization, job.Scope.Job, scopes, events, int64(job.Checkpoint+1), ciphers)
	if err != nil {
		return err
	}
	if changed.RowsAffected() != int64(len(facts)) {
		return errHistoricalArtifactEvidence
	}
	return nil
}

// Completing this phase is not completing the job. Subsequent phases must
// reconstruct whole groups and publish current-authority result pages.
func (s *historicalJobStore) advanceHistoricalConversationScan(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalConversationScanWork, error) {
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
	if job.Query.Family != "conversations" || job.Pages != 0 {
		return empty, errHistoricalArtifactEvidence
	}
	present, err := lockHistoricalConversationFacts(ctx, tx)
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
	request, q, err := decodeHistoricalRequest(now, job, plain)
	clear(plain)
	if err != nil || q.Family != "conversations" {
		return empty, errHistoricalArtifactEvidence
	}
	cursor := historicalConversationScanCursor{Phase: "conversation-source-v1"}
	if job.Checkpoint > 0 {
		scope := job.Scope
		scope.Purpose, scope.Index = "cursor", job.Checkpoint
		plain, err = openHistoricalArtifact(now, root, scope, job.Cursor)
		if err != nil {
			return empty, err
		}
		cursor, err = decodeHistoricalConversationScanCursor(plain, q)
		clear(plain)
		if err != nil {
			return empty, err
		}
		if cursor.Source.Done {
			return historicalConversationScanWork{ScanComplete: true}, nil
		}
	} else if len(job.Cursor) != 0 {
		return empty, errHistoricalArtifactEvidence
	}
	batch, err := historicalConversationCandidateBatchWithNames(ctx, tx, role, job, q, request.Snapshot, q.From, cursor.Source, root, now)
	if err != nil {
		return empty, err
	}
	if err = insertHistoricalConversationFactsTx(ctx, tx, job, now, root, q, batch.Facts); err != nil {
		return empty, err
	}
	cursor.Source = batch.Next
	wire, err := json.Marshal(cursor)
	if err != nil {
		return empty, err
	}
	defer clear(wire)
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint+1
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
	return historicalConversationScanWork{Scanned: batch.Scanned, Stored: len(batch.Facts), ScanComplete: batch.Next.Done}, nil
}
