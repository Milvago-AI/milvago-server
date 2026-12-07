package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

type historicalAuditWork struct {
	Scanned, Matched int
	Complete         bool
}

// Reload progress under the job lock. A successful commit whose acknowledgement
// was lost must resume the durable cursor, not the caller's earlier claim copy.
func historicalFrameJob(ctx context.Context, tx pgx.Tx, claimed historicalJob) (historicalJob, time.Time, error) {
	var job historicalJob
	var expires, now time.Time
	err := tx.QueryRow(ctx, `SELECT job_id::text,actor_id::text,key_id,authority,created_at,expires_at,
 reserved_bytes,used_bytes,page_count,attempts,lease_until,request_cipher,family,query_from,query_until,
 include_content,include_identity,checkpoint_index,cursor_cipher,clock_timestamp()
 FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2 AND state='running'
 AND lease_id=$3 AND lease_until>clock_timestamp() AND expires_at>clock_timestamp() FOR UPDATE`,
		claimed.Scope.Organization, claimed.Scope.Job, claimed.Lease).Scan(&job.Scope.Job, &job.Scope.Actor,
		&job.Scope.KeyID, &job.Scope.Authority, &job.Created, &expires, &job.Reserved, &job.Used, &job.Pages,
		&job.Attempts, &job.LeaseUntil, &job.Request, &job.Query.Family, &job.Query.From, &job.Query.Until,
		&job.Query.Content, &job.Query.Identity, &job.Checkpoint, &job.Cursor, &now)
	if err != nil {
		return historicalJob{}, time.Time{}, err
	}
	job.Scope.Version, job.Scope.Organization, job.Scope.Purpose = 1, claimed.Scope.Organization, "request"
	job.Scope.ExpiresMicros = expires.UnixMicro()
	job.State, job.Lease = "running", claimed.Lease
	if job.Scope != claimed.Scope || job.Checkpoint == ^uint32(0) {
		return historicalJob{}, time.Time{}, errHistoricalArtifactEvidence
	}
	return job, now, nil
}

func decodeHistoricalAuditCursor(wire []byte, query historicalQuery) (historicalAuditCursor, error) {
	var cursor historicalAuditCursor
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
	if decoder.Decode(&cursor) != nil || !historicalAuditCursorValid(cursor, query) || cursor.Done {
		return historicalAuditCursor{}, errHistoricalArtifactEvidence
	}
	return cursor, nil
}

type historicalIDSourceReader func(context.Context, pgx.Tx, string, historicalJob, historicalQuery, string, time.Time, historicalAuditCursor) (historicalAuditProbe, error)

func (s *historicalJobStore) advanceHistoricalAudit(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalAuditWork, error) {
	return s.advanceHistoricalIDSource(ctx, claimed, role, ring, "audit", historicalAuditWorkSource)
}

func (s *historicalJobStore) advanceHistoricalDLP(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalAuditWork, error) {
	return s.advanceHistoricalIDSource(ctx, claimed, role, ring, "dlp", historicalDLPWorkSource)
}

func (s *historicalJobStore) advanceHistoricalDiscovery(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalAuditWork, error) {
	return s.advanceHistoricalIDSource(ctx, claimed, role, ring, "discovery", historicalDiscoveryWorkSource)
}

func historicalDiscoveryWorkSource(ctx context.Context, tx pgx.Tx, role string, job historicalJob, query historicalQuery, snapshot string, _ time.Time, cursor historicalAuditCursor) (historicalAuditProbe, error) {
	return historicalDiscoveryCandidateBatch(ctx, tx, role, job, query, snapshot, cursor)
}

func historicalAuditWorkSource(ctx context.Context, tx pgx.Tx, role string, job historicalJob, query historicalQuery, snapshot string, now time.Time, cursor historicalAuditCursor) (historicalAuditProbe, error) {
	// Audit has its own retention policy, pinned in the authority frame.
	var days int
	if err := tx.QueryRow(ctx, `SELECT audit_retention_days FROM public.settings WHERE organization_id=$1`, job.Scope.Organization).Scan(&days); err != nil {
		return historicalAuditProbe{}, err
	}
	if days < 730 || days > maxDataRetentionDays {
		return historicalAuditProbe{}, errHistoricalArtifactEvidence
	}
	return historicalAuditCandidateBatch(ctx, tx, role, job, query, snapshot, now.UTC().AddDate(0, 0, -days), cursor)
}

func historicalDLPWorkSource(ctx context.Context, tx pgx.Tx, role string, job historicalJob, query historicalQuery, snapshot string, _ time.Time, cursor historicalAuditCursor) (historicalAuditProbe, error) {
	// DLP uses the current business floor and the decision's original expiry.
	probe, err := historicalDLPCandidateBatch(ctx, tx, role, job, query, snapshot, query.From, cursor)
	return historicalAuditProbe(probe), err
}

// One source batch, one bounded owner transaction and no browser session. Only
// locator ciphertext is persisted; downloads still need current disclosure.
// Retained roots may finish an already accepted job. New admission continues to
// use ring.seal, which only accepts the active root. No root escapes this frame.
func (s *historicalJobStore) advanceHistoricalIDSource(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing, family string, read historicalIDSourceReader) (historicalAuditWork, error) {
	var work historicalAuditWork
	if s == nil || ring == nil || read == nil {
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
	if err != nil || query.Family != family {
		return work, errHistoricalArtifactEvidence
	}
	var cursor historicalAuditCursor
	if job.Checkpoint > 0 {
		scope := job.Scope
		scope.Purpose, scope.Index = "cursor", job.Checkpoint
		plain, err = openHistoricalArtifact(now, key, scope, job.Cursor)
		if err != nil {
			return work, err
		}
		cursor, err = decodeHistoricalAuditCursor(plain, query)
		clear(plain)
		if err != nil {
			return work, err
		}
	} else if len(job.Cursor) != 0 {
		return work, errHistoricalArtifactEvidence
	}
	probe, err := read(ctx, tx, role, job, query, request.Snapshot, now, cursor)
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
	return historicalAuditWork{Scanned: probe.Scanned, Matched: len(probe.Locators), Complete: probe.Next.Done}, nil
}
