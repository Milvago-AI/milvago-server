package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"time"
	"unicode/utf8"
)

type historicalEventWork struct {
	Scanned, Matched int
	Complete         bool
}

func decodeHistoricalEventCursor(wire []byte, query historicalQuery) (historicalEventCursor, error) {
	return decodeHistoricalCompositeCursor(wire, query, false)
}

func decodeHistoricalCompositeCursor(wire []byte, query historicalQuery, allowDone bool) (historicalEventCursor, error) {
	var cursor historicalEventCursor
	if len(wire) == 0 || len(wire) > 8192 || !utf8.Valid(wire) {
		return cursor, errHistoricalArtifactEvidence
	}
	scanner := json.NewDecoder(bytes.NewReader(wire))
	tokens := 128
	if scanHistoricalJSON(scanner, 0, &tokens) != nil {
		return cursor, errHistoricalArtifactEvidence
	}
	if _, err := scanner.Token(); err != io.EOF {
		return cursor, errHistoricalArtifactEvidence
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&cursor) != nil || !historicalEventCursorValid(cursor, query) || (!allowDone && cursor.Done) {
		return historicalEventCursor{}, errHistoricalArtifactEvidence
	}
	return cursor, nil
}

// One source batch, one bounded owner transaction and no browser session. Only
// locator ciphertext is persisted; downloads still need current disclosure.
// Retained roots may finish an already accepted job. New admission continues to
// use ring.seal, which only accepts the active root. No root escapes this frame.
func (s *historicalJobStore) advanceHistoricalEvents(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalEventWork, error) {
	var work historicalEventWork
	if s == nil || ring == nil {
		return work, errHistoricalArtifactEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := s.beginAuthorizedFrame(ctx, claimed, role)
	if err != nil {
		return work, err
	}
	defer rollbackReadmodelWork(tx)
	job, now, err := historicalFrameJob(ctx, tx, claimed)
	if err != nil {
		return work, err
	}
	ring.mu.RLock()
	defer ring.mu.RUnlock()
	key := ring.keys[job.Scope.KeyID]
	if len(key) != 32 {
		return work, errHistoricalArtifactEvidence
	}
	plain, err := openHistoricalArtifact(now, key, job.Scope, job.Request)
	if err != nil {
		return work, err
	}
	request, query, err := decodeHistoricalRequest(now, job, plain)
	clear(plain)
	if err != nil || query.Family != "events" {
		return work, errHistoricalArtifactEvidence
	}
	var cursor historicalEventCursor
	if job.Checkpoint > 0 {
		scope := job.Scope
		scope.Purpose, scope.Index = "cursor", job.Checkpoint
		plain, err = openHistoricalArtifact(now, key, scope, job.Cursor)
		if err != nil {
			return work, err
		}
		cursor, err = decodeHistoricalEventCursor(plain, query)
		clear(plain)
		if err != nil {
			return work, err
		}
	} else if len(job.Cursor) != 0 {
		return work, errHistoricalArtifactEvidence
	}
	// The source resolves the current monotone business cutoff itself.
	probe, err := historicalEventCandidateBatch(ctx, tx, role, job, query, request.Snapshot, query.From, cursor)
	if err != nil {
		return work, err
	}
	batch := historicalBatch{Checkpoint: job.Checkpoint, Page: uint32(job.Pages), Complete: probe.Next.Done}
	seal := func(purpose string, index uint32, value any) ([]byte, error) {
		wire, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		defer clear(wire)
		scope := job.Scope
		scope.Purpose, scope.Index = purpose, index
		return sealHistoricalArtifact(now, key, scope, wire)
	}
	if len(probe.Locators) > 0 {
		batch.Result, err = seal("result", uint32(job.Pages), probe.Locators)
		if err != nil {
			return work, err
		}
	}
	if !probe.Next.Done {
		batch.Cursor, err = seal("cursor", job.Checkpoint+1, probe.Next)
		if err != nil {
			return work, err
		}
	}
	if err = s.publishBatchTx(ctx, tx, job.Scope, job.Lease, batch); err != nil {
		return work, err
	}
	if !batch.Complete {
		if _, err = tx.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=least(expires_at,clock_timestamp()+interval '30 seconds')
 WHERE organization_id=$1 AND job_id=$2 AND state='running' AND lease_id=$3`, job.Scope.Organization, job.Scope.Job, job.Lease); err != nil {
			return work, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return work, err
	}
	return historicalEventWork{Scanned: probe.Scanned, Matched: len(probe.Locators), Complete: probe.Next.Done}, nil
}
