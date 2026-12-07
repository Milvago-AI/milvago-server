package app

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// Charge row and token overhead alongside ciphertext. This is a logical quota,
// independent of measured heap, index, WAL and backup capacity.
const historicalInventoryWebPartCharge = 128

type historicalInventoryWebScanWork struct {
	Scanned      int
	Groups       int
	ScanComplete bool
}

// The caller pins both the validated staging table and the authorized job row
// in the transaction that will publish the next cursor.
func mergeHistoricalInventoryWebBatchTx(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, q historicalQuery, deltas []historicalInventoryWebDelta) error {
	if tx == nil || len(deltas) > 128 || job.Checkpoint == ^uint32(0) || job.Pages != 0 || job.Query.Family != "inventory" || job.State != "running" {
		return errHistoricalArtifactEvidence
	}
	if len(deltas) == 0 {
		return nil
	}
	n := len(deltas)
	keys := make([]historicalInventoryPartTokens, n)
	groups, devices := make([][]byte, n), make([][]byte, n)
	position := make(map[historicalInventoryPartTokens]int, n)
	merged := append([]historicalInventoryWebDelta(nil), deltas...)
	for i, d := range merged {
		if !validHistoricalInventoryWebDelta(d, q) {
			return errHistoricalArtifactEvidence
		}
		key, err := historicalInventoryWebTokens(now, root, job.Scope, d.Provider, d.Device)
		if err != nil {
			return err
		}
		if _, exists := position[key]; exists {
			return errHistoricalArtifactEvidence
		}
		position[key] = i
		keys[i] = key
		groups[i], devices[i] = keys[i].Group[:], keys[i].Device[:]
	}
	rows, err := tx.Query(ctx, `SELECT w.group_token,w.device_token,p.checkpoint_index,p.counter_cipher
 FROM unnest($3::bytea[],$4::bytea[]) w(group_token,device_token)
 JOIN LATERAL(SELECT p.checkpoint_index,
 CASE WHEN octet_length(p.counter_cipher) BETWEEN 29 AND 2076 THEN p.counter_cipher END counter_cipher
 FROM public.historical_inventory_web_parts p WHERE p.organization_id=$1 AND p.job_id=$2
 AND p.group_token=w.group_token AND p.device_token=w.device_token OFFSET 0)p ON true`, job.Scope.Organization, job.Scope.Job, groups, devices)
	if err != nil {
		return err
	}
	defer rows.Close()
	oldSize := make([]int, n)
	for rows.Next() {
		var g, d, wire []byte
		var sequence int64
		if err = rows.Scan(&g, &d, &sequence, &wire); err != nil {
			return err
		}
		if len(g) != 32 || len(d) != 32 || sequence < 1 || sequence > int64(job.Checkpoint) {
			return errHistoricalArtifactEvidence
		}
		key := historicalInventoryPartTokens{Group: [32]byte(g), Device: [32]byte(d)}
		i, exists := position[key]
		if !exists || oldSize[i] != 0 || len(wire) == 0 {
			return errHistoricalArtifactEvidence
		}
		oldSize[i] = len(wire) + historicalInventoryWebPartCharge
		old, err := openHistoricalInventoryWebPart(now, root, job.Scope, q, key, uint32(sequence), wire)
		clear(wire)
		if err != nil {
			return err
		}
		merged[i], err = mergeHistoricalInventoryWebParts(q, old, merged[i])
		if err != nil {
			return err
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	rows.Close()

	ciphertext := make([][]byte, n)
	sequence := job.Checkpoint + 1
	var added int64
	for i, part := range merged {
		key, wire, err := sealHistoricalInventoryWebPart(now, root, job.Scope, q, sequence, part)
		if err != nil {
			return err
		}
		if key != keys[i] {
			return errHistoricalArtifactEvidence
		}
		ciphertext[i] = wire
		added += int64(len(wire) + historicalInventoryWebPartCharge - oldSize[i])
	}
	if added > job.Reserved-job.Used {
		return errHistoricalJobQuota
	}
	changed, err := tx.Exec(ctx, `UPDATE public.historical_jobs SET used_bytes=used_bytes+$5
 WHERE organization_id=$1 AND job_id=$2 AND state='running' AND lease_id=$3
 AND checkpoint_index=$4 AND lease_until>clock_timestamp() AND expires_at>clock_timestamp()
 AND used_bytes+$5<=reserved_bytes`, job.Scope.Organization, job.Scope.Job, job.Lease, int64(job.Checkpoint), added)
	if err != nil {
		return err
	}
	if changed.RowsAffected() != 1 {
		return errHistoricalArtifactEvidence
	}
	changed, err = tx.Exec(ctx, `INSERT INTO public.historical_inventory_web_parts AS p
 (organization_id,job_id,group_token,device_token,checkpoint_index,counter_cipher)
 SELECT $1::uuid,$2::uuid,w.group_token,w.device_token,$5::bigint,w.counter_cipher
 FROM unnest($3::bytea[],$4::bytea[],$6::bytea[]) w(group_token,device_token,counter_cipher)
 ON CONFLICT(organization_id,job_id,group_token,device_token) DO UPDATE
 SET checkpoint_index=excluded.checkpoint_index,counter_cipher=excluded.counter_cipher
 WHERE p.checkpoint_index<excluded.checkpoint_index`,
		job.Scope.Organization, job.Scope.Job, groups, devices, int64(sequence), ciphertext)
	if err != nil {
		return err
	}
	if changed.RowsAffected() != int64(n) {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func decodeHistoricalInventoryWebScanCursor(wire []byte, q historicalQuery) (historicalEventCursor, error) {
	cursor, err := decodeHistoricalCompositeCursor(wire, q, true)
	if err != nil || cursor.Day.IsZero() {
		return historicalEventCursor{}, errHistoricalArtifactEvidence
	}
	cursor.Day, cursor.After = cursor.Day.UTC(), cursor.After.UTC()
	canonical, err := json.Marshal(cursor)
	defer clear(canonical)
	if err != nil || !bytes.Equal(wire, canonical) {
		return historicalEventCursor{}, errHistoricalArtifactEvidence
	}
	return cursor, nil
}

// Scan-only internal stage. Completing source enumeration is not a published
// result: the next phase must reduce and reauthorize the accumulated parts.
func (s *historicalJobStore) advanceHistoricalInventoryWebScan(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalInventoryWebScanWork, error) {
	var work historicalInventoryWebScanWork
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
	if job.Query.Family != "inventory" || job.Pages != 0 {
		return work, errHistoricalArtifactEvidence
	}
	present, err := lockHistoricalInventoryWebParts(ctx, tx)
	if err != nil {
		return work, err
	}
	if !present {
		return work, errHistoricalArtifactEvidence
	}
	ring.mu.RLock()
	defer ring.mu.RUnlock()
	root := ring.keys[job.Scope.KeyID]
	plain, err := openHistoricalArtifact(now, root, job.Scope, job.Request)
	if err != nil {
		return work, err
	}
	request, q, err := decodeHistoricalRequest(now, job, plain)
	clear(plain)
	if err != nil || !historicalInventoryWebScope(q) {
		return work, errHistoricalArtifactEvidence
	}
	var cursor historicalEventCursor
	if job.Checkpoint > 0 {
		scope := job.Scope
		scope.Purpose, scope.Index = "cursor", job.Checkpoint
		plain, err = openHistoricalArtifact(now, root, scope, job.Cursor)
		if err != nil {
			return work, err
		}
		cursor, err = decodeHistoricalInventoryWebScanCursor(plain, q)
		clear(plain)
		if err != nil {
			return work, err
		}
		if cursor.Done {
			return historicalInventoryWebScanWork{ScanComplete: true}, nil
		}
	} else if len(job.Cursor) != 0 {
		return work, errHistoricalArtifactEvidence
	}
	probe, err := historicalInventoryWebCandidateBatch(ctx, tx, role, job, q, request.Snapshot, cursor)
	if err != nil {
		return work, err
	}
	if err = mergeHistoricalInventoryWebBatchTx(ctx, tx, job, now, root, q, probe.Deltas); err != nil {
		return work, err
	}
	wire, err := json.Marshal(probe.Next)
	if err != nil {
		return work, err
	}
	defer clear(wire)
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint+1
	checkpoint, err := sealHistoricalArtifact(now, root, scope, wire)
	if err != nil {
		return work, err
	}
	if err = s.publishBatchTx(ctx, tx, job.Scope, job.Lease, historicalBatch{Checkpoint: job.Checkpoint, Cursor: checkpoint}); err != nil {
		return work, err
	}
	changed, err := tx.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=least(expires_at,clock_timestamp()+interval '30 seconds')
 WHERE organization_id=$1 AND job_id=$2 AND state='running' AND lease_id=$3 AND expires_at>clock_timestamp()`, job.Scope.Organization, job.Scope.Job, job.Lease)
	if err != nil {
		return work, err
	}
	if changed.RowsAffected() != 1 {
		return work, errHistoricalArtifactEvidence
	}
	if err = tx.Commit(ctx); err != nil {
		return work, err
	}
	return historicalInventoryWebScanWork{Scanned: probe.Scanned, Groups: len(probe.Deltas), ScanComplete: probe.Next.Done}, nil
}
