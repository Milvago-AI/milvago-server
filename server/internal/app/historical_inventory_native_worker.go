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
const historicalInventoryNativePartCharge = 192

type historicalInventoryNativeScanWork struct {
	Scanned       int
	Contributions int
	ScanComplete  bool
}

// The caller pins both the validated staging table and the authorized job row
// in the transaction that will publish the next cursor.
func mergeHistoricalInventoryNativeBatchTx(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, q historicalQuery, deltas []historicalInventoryNativeDelta) error {
	if tx == nil || len(deltas) > historicalInventoryNativeBatchLimit || job.Checkpoint == ^uint32(0) || job.Query.Family != "inventory" || job.State != "running" {
		return errHistoricalArtifactEvidence
	}
	if len(deltas) == 0 {
		return nil
	}
	// Collapse repeated signatures/reports before any SQL probe. The encrypted
	// identity is still compared on every merge, including token collisions.
	position := make(map[historicalInventoryNativeTokens]int, len(deltas))
	merged := make([]historicalInventoryNativeDelta, 0, len(deltas))
	keys := make([]historicalInventoryNativeTokens, 0, len(deltas))
	groups, devices, members := make([][]byte, 0, len(deltas)), make([][]byte, 0, len(deltas)), make([][]byte, 0, len(deltas))
	for _, d := range deltas {
		if !validHistoricalInventoryNativeDelta(d, q) {
			return errHistoricalArtifactEvidence
		}
		key, err := historicalInventoryNativeAddresses(now, root, job.Scope, d)
		if err != nil {
			return err
		}
		if i, exists := position[key]; exists {
			merged[i], err = mergeHistoricalInventoryNativeParts(q, merged[i], d)
			if err != nil {
				return err
			}
			continue
		}
		position[key] = len(merged)
		merged = append(merged, d)
		keys = append(keys, key)
		groups, devices, members = append(groups, key.Group[:]), append(devices, key.Device[:]), append(members, key.Member[:])
	}
	n := len(merged)
	rows, err := tx.Query(ctx, `SELECT w.group_token,w.device_token,w.member_token,p.checkpoint_index,p.counter_cipher
 FROM unnest($3::bytea[],$4::bytea[],$5::bytea[]) w(group_token,device_token,member_token)
 JOIN LATERAL(SELECT p.checkpoint_index,
 CASE WHEN octet_length(p.counter_cipher) BETWEEN 29 AND 2076 THEN p.counter_cipher END counter_cipher
 FROM public.historical_inventory_native_parts p WHERE p.organization_id=$1 AND p.job_id=$2
 AND p.group_token=w.group_token AND p.device_token=w.device_token AND p.member_token=w.member_token OFFSET 0)p ON true`, job.Scope.Organization, job.Scope.Job, groups, devices, members)
	if err != nil {
		return err
	}
	defer rows.Close()
	oldSize := make([]int, n)
	for rows.Next() {
		var g, d, m, wire []byte
		var sequence int64
		if err = rows.Scan(&g, &d, &m, &sequence, &wire); err != nil {
			return err
		}
		if len(g) != 32 || len(d) != 32 || len(m) != 32 || sequence < 1 || sequence > int64(job.Checkpoint) {
			return errHistoricalArtifactEvidence
		}
		key := historicalInventoryNativeTokens{Group: [32]byte(g), Device: [32]byte(d), Member: [32]byte(m)}
		i, exists := position[key]
		if !exists || oldSize[i] != 0 || len(wire) == 0 {
			return errHistoricalArtifactEvidence
		}
		oldSize[i] = len(wire) + historicalInventoryNativePartCharge
		old, err := openHistoricalInventoryNativePart(now, root, job.Scope, q, key, uint32(sequence), wire)
		clear(wire)
		if err != nil {
			return err
		}
		merged[i], err = mergeHistoricalInventoryNativeParts(q, old, merged[i])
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
		key, wire, err := sealHistoricalInventoryNativePart(now, root, job.Scope, q, sequence, part)
		if err != nil {
			return err
		}
		if key != keys[i] {
			return errHistoricalArtifactEvidence
		}
		ciphertext[i] = wire
		added += int64(len(wire) + historicalInventoryNativePartCharge - oldSize[i])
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
	changed, err = tx.Exec(ctx, `INSERT INTO public.historical_inventory_native_parts AS p
 (organization_id,job_id,group_token,device_token,member_token,checkpoint_index,counter_cipher)
 SELECT $1::uuid,$2::uuid,w.group_token,w.device_token,w.member_token,$6::bigint,w.counter_cipher
 FROM unnest($3::bytea[],$4::bytea[],$5::bytea[],$7::bytea[]) w(group_token,device_token,member_token,counter_cipher)
 ON CONFLICT(organization_id,job_id,group_token,device_token,member_token) DO UPDATE
 SET checkpoint_index=excluded.checkpoint_index,counter_cipher=excluded.counter_cipher
 WHERE p.checkpoint_index<excluded.checkpoint_index`,
		job.Scope.Organization, job.Scope.Job, groups, devices, members, int64(sequence), ciphertext)
	if err != nil {
		return err
	}
	if changed.RowsAffected() != int64(n) {
		return errHistoricalArtifactEvidence
	}
	return nil
}

type historicalInventoryNativeScanProgress struct {
	WebComplete bool                  `json:"web_complete,omitempty"`
	Phase       string                `json:"phase"`
	Source      historicalEventCursor `json:"source"`
	BasePages   int                   `json:"base_pages"`
	Earliest    time.Time             `json:"earliest"`
}

func decodeHistoricalInventoryNativeScanProgress(wire []byte, q historicalQuery) (historicalInventoryNativeScanProgress, error) {
	var empty, p historicalInventoryNativeScanProgress
	if len(wire) == 0 || len(wire) > 8192 {
		return empty, errHistoricalArtifactEvidence
	}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || p.Phase != "inventory-native-scan" || p.BasePages < 0 || p.BasePages > 65536 || p.Source.Day.IsZero() {
		return empty, errHistoricalArtifactEvidence
	}
	source, err := json.Marshal(p.Source)
	if err != nil {
		return empty, errHistoricalArtifactEvidence
	}
	if _, err = decodeHistoricalCompositeCursor(source, q, true); err != nil {
		return empty, errHistoricalArtifactEvidence
	}
	if (p.BasePages > 0 && p.Earliest.IsZero()) || (!p.Earliest.IsZero() && (p.Earliest.Nanosecond()%1000 != 0 || p.Earliest.Before(q.From) || !p.Earliest.Before(q.Until))) {
		return empty, errHistoricalArtifactEvidence
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(wire, canonical) {
		return empty, errHistoricalArtifactEvidence
	}
	return p, nil
}

func decodeHistoricalInventoryNativeScanCursor(wire []byte, q historicalQuery) (historicalEventCursor, error) {
	p, err := decodeHistoricalInventoryNativeScanProgress(wire, q)
	return p.Source, err
}

// Scan-only internal stage. Completing source enumeration is not a published
// result: the next phase must reduce and reauthorize the accumulated parts.
func (s *historicalJobStore) advanceHistoricalInventoryNativeScan(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalInventoryNativeScanWork, error) {
	var work historicalInventoryNativeScanWork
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
	if job.Query.Family != "inventory" {
		return work, errHistoricalArtifactEvidence
	}
	present, err := lockHistoricalInventoryNativeParts(ctx, tx)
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
	if err != nil || !historicalInventoryWebScope(q) || len(q.Filters.Providers) != 0 {
		return work, errHistoricalArtifactEvidence
	}
	cutoff, err := historicalEventReadCutoff(ctx, tx, role)
	if err != nil {
		return work, err
	}
	progress := historicalInventoryNativeScanProgress{Phase: "inventory-native-scan"}
	if job.Checkpoint > 0 {
		scope := job.Scope
		scope.Purpose, scope.Index = "cursor", job.Checkpoint
		plain, err = openHistoricalArtifact(now, root, scope, job.Cursor)
		if err != nil {
			return work, err
		}
		progress, err = decodeHistoricalInventoryNativeScanProgress(plain, q)
		if err != nil {
			web, webErr := decodeHistoricalInventoryWebPublishCursor(plain, job, now, root, q, cutoff)
			if webErr != nil || web.Phase != "inventory-web-ready" {
				clear(plain)
				return work, errHistoricalArtifactEvidence
			}
			progress = historicalInventoryNativeScanProgress{Phase: "inventory-native-scan", BasePages: job.Pages, Earliest: web.Earliest, WebComplete: true}
		}
		clear(plain)
		if job.Pages != progress.BasePages || (!progress.Earliest.IsZero() && progress.Earliest.Before(cutoff)) {
			return work, errHistoricalArtifactEvidence
		}
		if progress.Source.Done {
			return historicalInventoryNativeScanWork{ScanComplete: true}, nil
		}
	} else if len(job.Cursor) != 0 || job.Pages != 0 {
		return work, errHistoricalArtifactEvidence
	}
	probe, err := historicalInventoryDiscoveryCandidateBatch(ctx, tx, role, job, q, request.Snapshot, progress.Source)
	if err != nil {
		return work, err
	}
	deltas, err := historicalInventoryNativeDeltas(q, probe.Records)
	if err != nil {
		return work, err
	}
	if err = mergeHistoricalInventoryNativeBatchTx(ctx, tx, job, now, root, q, deltas); err != nil {
		return work, err
	}
	progress.Source = probe.Next
	for _, d := range deltas {
		if progress.Earliest.IsZero() || d.FirstAt.Before(progress.Earliest) {
			progress.Earliest = d.FirstAt
		}
	}
	wire, err := json.Marshal(progress)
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
	if err = s.publishBatchTx(ctx, tx, job.Scope, job.Lease, historicalBatch{Checkpoint: job.Checkpoint, Page: uint32(job.Pages), Cursor: checkpoint}); err != nil {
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
	return historicalInventoryNativeScanWork{Scanned: probe.Scanned, Contributions: len(deltas), ScanComplete: probe.Next.Done}, nil
}

func marshalHistoricalInventoryNativeCursor(cursor historicalEventCursor) ([]byte, error) {
	return json.Marshal(historicalInventoryNativeScanProgress{Phase: "inventory-native-scan", Source: cursor})
}
