package app

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

type historicalConversationDLPProgress struct {
	Phase    string                          `json:"phase"`
	Selected historicalEventCursor           `json:"selected"`
	Source   historicalConversationDLPCursor `json:"source"`
}

func decodeHistoricalConversationDLPProgress(wire []byte, q historicalQuery) (historicalConversationDLPProgress, error) {
	var p historicalConversationDLPProgress
	if len(wire) == 0 || len(wire) > 8192 || q.Family != "conversations" {
		return p, errHistoricalArtifactEvidence
	}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || p.Phase != "conversation-dlp-v1" || !p.Selected.Done || !historicalEventCursorValid(p.Selected, q) || !historicalConversationDLPCursorValid(p.Source, q) {
		return p, errHistoricalArtifactEvidence
	}
	canonical, err := json.Marshal(p)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, wire) {
		return historicalConversationDLPProgress{}, errHistoricalArtifactEvidence
	}
	return p, nil
}

func decodeHistoricalConversationCountsCompletion(wire []byte, q historicalQuery) (historicalEventCursor, error) {
	if p, e := decodeHistoricalConversationCountsProgress(wire, q); e == nil && p.Done {
		return p.Selected, nil
	}
	if p, e := decodeHistoricalConversationDLPProgress(wire, q); e == nil {
		return p.Selected, nil
	}
	return historicalEventCursor{}, errHistoricalArtifactEvidence
}

func (s *historicalJobStore) advanceHistoricalConversationDLP(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalConversationScanWork, error) {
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
	p, e := decodeHistoricalConversationDLPProgress(wire, q)
	if e != nil {
		previous, e := decodeHistoricalConversationCountsProgress(wire, q)
		if e != nil || !previous.Done {
			clear(wire)
			return empty, errHistoricalArtifactEvidence
		}
		p = historicalConversationDLPProgress{Phase: "conversation-dlp-v1", Selected: previous.Selected}
	}
	clear(wire)
	if p.Source.Done {
		return historicalConversationScanWork{ScanComplete: true}, nil
	}
	frame, err := historicalConversationDLPBatch(ctx, tx, job, role, root, p.Source)
	if err != nil {
		return empty, err
	}
	stored, err := writeHistoricalConversationDLPEventsTx(ctx, tx, job, now, root, q, frame.Associations)
	if err != nil {
		return empty, err
	}
	p.Source = frame.Next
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
	return historicalConversationScanWork{Scanned: frame.Scanned, Stored: stored, ScanComplete: frame.Next.Done}, nil
}
