package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"time"
	"unicode/utf8"
)

type historicalInventoryNativePublishCursor struct {
	WebComplete      bool                                     `json:"web_complete,omitempty"`
	Version          int                                      `json:"v"`
	Phase            string                                   `json:"phase"`
	BasePages        int                                      `json:"base_pages"`
	SourceCheckpoint uint32                                   `json:"source_checkpoint"`
	Earliest         time.Time                                `json:"earliest"`
	Reduction        historicalInventoryNativeReductionCursor `json:"reduction"`
}

type historicalInventoryNativePublishWork struct {
	Scanned, Published int
	LaneComplete       bool
}

type historicalInventoryNativePage struct {
	Version int                              `json:"v"`
	Lane    string                           `json:"lane"`
	Totals  []historicalInventoryNativeTotal `json:"totals"`
}

func decodeHistoricalInventoryNativePublishCursor(wire []byte, job historicalJob, now time.Time, root []byte, q historicalQuery, cutoff time.Time) (historicalInventoryNativePublishCursor, error) {
	var empty, cursor historicalInventoryNativePublishCursor
	if len(wire) == 0 || len(wire) > 8192 || !utf8.Valid(wire) {
		return empty, errHistoricalArtifactEvidence
	}
	scanner := json.NewDecoder(bytes.NewReader(wire))
	tokens := 256
	if scanHistoricalJSON(scanner, 0, &tokens) != nil {
		return empty, errHistoricalArtifactEvidence
	}
	if _, err := scanner.Token(); err != io.EOF {
		return empty, errHistoricalArtifactEvidence
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&cursor) != nil || cursor.Version != 1 ||
		cursor.SourceCheckpoint == 0 || cursor.SourceCheckpoint >= job.Checkpoint ||
		!historicalInventoryNativeReductionCursorValid(now, root, job, q, cutoff, cursor.Reduction) {
		return empty, errHistoricalArtifactEvidence
	}
	if (cursor.Phase != "inventory-native-reduce" || cursor.Reduction.Done) &&
		(cursor.Phase != "inventory-native-ready" || cursor.Reduction != (historicalInventoryNativeReductionCursor{Done: true})) {
		return empty, errHistoricalArtifactEvidence
	}
	if cursor.BasePages < 0 || cursor.BasePages > job.Pages || ((cursor.Reduction.Set || job.Pages > 0) && cursor.Earliest.IsZero()) ||
		(!cursor.Earliest.IsZero() && (cursor.Earliest.Nanosecond()%1000 != 0 ||
			cursor.Earliest.Before(q.From) || cursor.Earliest.Before(cutoff) || !cursor.Earliest.Before(q.Until))) {
		return empty, errHistoricalArtifactEvidence
	}
	canonical, err := json.Marshal(cursor)
	defer clear(canonical)
	if err != nil || !bytes.Equal(wire, canonical) {
		return empty, errHistoricalArtifactEvidence
	}
	return cursor, nil
}

// Publication remains private until every inventory lane and the download
// authorization adapter are installed. Partial output is encrypted and the job
// stays running; a restart reads only its authenticated durable progress.
func (s *historicalJobStore) advanceHistoricalInventoryNativePublish(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalInventoryNativePublishWork, error) {
	var empty historicalInventoryNativePublishWork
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
	if err != nil || job.Query.Family != "inventory" || job.Checkpoint == 0 {
		return empty, errHistoricalArtifactEvidence
	}
	var allowed bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.effective_access($1,$2) a WHERE 'devices.read'=ANY(a.permissions) AND 'discovery.read'=ANY(a.permissions))`, job.Scope.Actor, job.Scope.Organization).Scan(&allowed); err != nil || !allowed {
		return empty, errHistoricalArtifactEvidence
	}
	present, err := lockHistoricalInventoryNativeParts(ctx, tx)
	if err != nil || !present {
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
	if err != nil || !historicalInventoryWebScope(q) || len(q.Filters.Providers) != 0 {
		return empty, errHistoricalArtifactEvidence
	}
	cutoff, err := historicalEventReadCutoff(ctx, tx, role)
	if err != nil {
		return empty, err
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	plain, err = openHistoricalArtifact(now, root, scope, job.Cursor)
	if err != nil {
		return empty, err
	}
	progress, err := decodeHistoricalInventoryNativePublishCursor(plain, job, now, root, q, cutoff)
	if err != nil {
		scanned, scanErr := decodeHistoricalInventoryNativeScanProgress(plain, q)
		if scanErr != nil || !scanned.Source.Done || job.Pages != scanned.BasePages || (!scanned.Earliest.IsZero() && scanned.Earliest.Before(cutoff)) {
			clear(plain)
			return empty, errHistoricalArtifactEvidence
		}
		progress = historicalInventoryNativePublishCursor{Version: 1, Phase: "inventory-native-reduce", SourceCheckpoint: job.Checkpoint, BasePages: scanned.BasePages, Earliest: scanned.Earliest, WebComplete: scanned.WebComplete}
	}
	clear(plain)
	if progress.Phase == "inventory-native-ready" {
		return historicalInventoryNativePublishWork{LaneComplete: true}, nil
	}
	// Counter AAD uses the immutable source checkpoint ceiling, independently
	// of the later publication checkpoints and output page count.
	source := job
	source.Checkpoint = progress.SourceCheckpoint
	source.Pages = 0 // The completed source stage had no output pages.
	if _, err = tx.Exec(ctx, `SET LOCAL enable_seqscan=off; SET LOCAL enable_bitmapscan=off; SET LOCAL jit=off`); err != nil {
		return empty, err
	}
	work, err := historicalInventoryNativeReductionBatchTx(ctx, tx, source, now, root, q, cutoff, progress.Reduction)
	if err != nil {
		return empty, err
	}
	observe := func(total historicalInventoryNativeTotal) {
		if progress.Earliest.IsZero() || total.FirstAt.Before(progress.Earliest) {
			progress.Earliest = total.FirstAt
		}
	}
	for _, total := range work.Totals {
		observe(total)
	}
	if work.Next.Pending != nil {
		observe(*work.Next.Pending)
	}
	// Finishing this lane cannot publish a complete multi-lane inventory.
	batch := historicalBatch{Checkpoint: job.Checkpoint, Page: uint32(job.Pages)}
	seal := func(purpose string, index uint32, value any) ([]byte, error) {
		wire, err := json.Marshal(value)
		defer clear(wire)
		if err != nil {
			return nil, errHistoricalArtifactEvidence
		}
		scope := job.Scope
		scope.Purpose, scope.Index = purpose, index
		return sealHistoricalArtifact(now, root, scope, wire)
	}
	if len(work.Totals) != 0 {
		batch.Result, err = seal("result", uint32(job.Pages), historicalInventoryNativePage{Version: 1, Lane: "native", Totals: work.Totals})
		if err != nil {
			return empty, err
		}
	}
	progress.Reduction = work.Next
	if work.Next.Done {
		progress.Phase = "inventory-native-ready"
	}
	batch.Cursor, err = seal("cursor", job.Checkpoint+1, progress)
	if err != nil {
		return empty, err
	}
	if err = s.publishBatchTx(ctx, tx, job.Scope, job.Lease, batch); err != nil {
		return empty, err
	}
	if !batch.Complete {
		changed, err := tx.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=least(expires_at,clock_timestamp()+interval '30 seconds')
 WHERE organization_id=$1 AND job_id=$2 AND state='running' AND lease_id=$3 AND expires_at>clock_timestamp()`, job.Scope.Organization, job.Scope.Job, job.Lease)
		if err != nil {
			return empty, err
		}
		if changed.RowsAffected() != 1 {
			return empty, errHistoricalArtifactEvidence
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return empty, err
	}
	return historicalInventoryNativePublishWork{Scanned: work.Scanned, Published: len(work.Totals), LaneComplete: work.Next.Done}, nil
}
