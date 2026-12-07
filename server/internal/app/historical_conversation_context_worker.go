package app

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"github.com/jackc/pgx/v5"
	"time"
)

type historicalConversationContextProgress struct {
	Phase    string                            `json:"phase"`
	Selected historicalEventCursor             `json:"selected"`
	After    [32]byte                          `json:"after"`
	Witness  *historicalConversationFactTokens `json:"witness,omitempty"`
	Source   historicalEventCursor             `json:"source"`
	Done     bool                              `json:"done"`
}

func historicalConversationContextRoot(now time.Time, root []byte, scope historicalArtifactContext) ([]byte, error) {
	if len(root) != 32 || scope.Purpose != "request" || scope.Index != 0 || scope.limit(now) == 0 {
		return nil, errHistoricalArtifactEvidence
	}
	wire, err := json.Marshal(scope)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, root, nil, "milvago/history/conversation-context-root/v1\x00"+string(wire), 32)
}

func decodeHistoricalConversationContextProgress(wire []byte, job historicalJob, q historicalQuery) (historicalConversationContextProgress, error) {
	var p historicalConversationContextProgress
	if len(wire) == 0 || len(wire) > 8192 || q.Family != "conversations" {
		return p, errHistoricalArtifactEvidence
	}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || p.Phase != "conversation-context-v1" || !p.Selected.Done || !historicalEventCursorValid(p.Selected, q) {
		return p, errHistoricalArtifactEvidence
	}
	if p.Witness == nil {
		if !p.Source.Day.IsZero() || !p.Source.After.IsZero() || p.Source.ID != "" || p.Source.Device != "" || p.Source.Set || p.Source.Done {
			return p, errHistoricalArtifactEvidence
		}
	} else if p.Done || p.Witness.Scope == ([32]byte{}) || p.Witness.Event == ([32]byte{}) || bytes.Compare(p.Witness.Scope[:], p.After[:]) <= 0 || !historicalEventCursorValid(p.Source, historicalConversationContextWindow(job)) {
		return p, errHistoricalArtifactEvidence
	}
	canonical, err := json.Marshal(p)
	defer clear(canonical)
	if err != nil || !bytes.Equal(wire, canonical) {
		return historicalConversationContextProgress{}, errHistoricalArtifactEvidence
	}
	return p, nil
}

func historicalConversationSelectedCompletion(now time.Time, root []byte, job historicalJob, q historicalQuery) (historicalEventCursor, error) {
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	plain, err := openHistoricalArtifact(now, root, scope, job.Cursor)
	if err != nil {
		return historicalEventCursor{}, err
	}
	defer clear(plain)
	if scan, e := decodeHistoricalConversationScanCursor(plain, q); e == nil && scan.Source.Done {
		return scan.Source, nil
	}
	progress, e := decodeHistoricalConversationContextProgress(plain, job, q)
	if e != nil {
		return historicalEventCursor{}, e
	}
	return progress.Selected, nil
}

func nextHistoricalConversationWitness(ctx context.Context, tx pgx.Tx, job historicalJob, after [32]byte) (*historicalConversationFactTokens, error) {
	var scope, event []byte
	err := tx.QueryRow(ctx, `SELECT scope_token,event_token FROM public.historical_conversation_facts
 WHERE organization_id=$1 AND job_id=$2 AND scope_token>$3 ORDER BY scope_token,event_token LIMIT 1`, job.Scope.Organization, job.Scope.Job, after[:]).Scan(&scope, &event)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(scope) != 32 || len(event) != 32 {
		return nil, errHistoricalArtifactEvidence
	}
	return &historicalConversationFactTokens{Scope: [32]byte(scope), Event: [32]byte(event)}, nil
}

// The selected source remains authenticated inside each subsequent checkpoint.
// Context uses separate storage and derived keys, so it cannot become a visible
// selected fact simply by copying a row or relabelling its table.
func (s *historicalJobStore) advanceHistoricalConversationContext(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalConversationScanWork, error) {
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
	present, err := lockHistoricalConversationContextFacts(ctx, tx)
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
	selected, err := historicalConversationSelectedCompletion(now, root, job, q)
	if err != nil {
		return empty, err
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	plain, err = openHistoricalArtifact(now, root, scope, job.Cursor)
	if err != nil {
		return empty, err
	}
	progress, e := decodeHistoricalConversationContextProgress(plain, job, q)
	clear(plain)
	if e != nil {
		progress = historicalConversationContextProgress{Phase: "conversation-context-v1", Selected: selected}
	}
	if progress.Done {
		return historicalConversationScanWork{ScanComplete: true}, nil
	}
	if progress.Witness == nil {
		progress.Witness, err = nextHistoricalConversationWitness(ctx, tx, job, progress.After)
		if err != nil {
			return empty, err
		}
		if progress.Witness == nil {
			progress.Done = true
		}
	}
	var batch historicalConversationSourceFrame
	if !progress.Done {
		batch, err = historicalConversationContextBatch(ctx, tx, role, job, root, *progress.Witness, progress.Source)
		if err != nil {
			return empty, err
		}
		contextRoot, e := historicalConversationContextRoot(now, root, job.Scope)
		if e != nil {
			return empty, e
		}
		defer clear(contextRoot)
		if err = insertHistoricalConversationFactsIntoTx(ctx, tx, job, now, contextRoot, historicalConversationContextWindow(job), batch.Facts, "public.historical_conversation_context_facts"); err != nil {
			return empty, err
		}
		progress.Source = batch.Next
		if progress.Source.Done {
			progress.After = progress.Witness.Scope
			progress.Witness = nil
			progress.Source = historicalEventCursor{}
		}
	}
	wire, err := json.Marshal(progress)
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
	return historicalConversationScanWork{Scanned: batch.Scanned, Stored: len(batch.Facts), ScanComplete: progress.Done}, nil
}
