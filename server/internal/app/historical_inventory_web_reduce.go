package app

import (
	"bytes"
	"context"
	"math"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

type historicalInventoryWebTotal struct {
	Provider string    `json:"provider"`
	Devices  int64     `json:"devices"`
	Visits   int64     `json:"visits"`
	Blocked  int64     `json:"blocked"`
	FirstAt  time.Time `json:"first_at"`
	LastAt   time.Time `json:"last_at"`
}

// The pending provider can span any number of bounded batches. Its count is
// exact because each authenticated (provider, device) occurs once in staging.
type historicalInventoryWebReductionCursor struct {
	After   historicalInventoryPartTokens `json:"after"`
	Set     bool                          `json:"set"`
	Done    bool                          `json:"done"`
	Pending *historicalInventoryWebTotal  `json:"pending,omitempty"`
}

type historicalInventoryWebReductionWork struct {
	Scanned int
	Totals  []historicalInventoryWebTotal
	Next    historicalInventoryWebReductionCursor
}

func historicalInventoryWebTotalValid(total historicalInventoryWebTotal, q historicalQuery, cutoff time.Time) bool {
	return historicalQueryText(total.Provider, 253) &&
		(len(q.Filters.Providers) == 0 || slices.Contains(q.Filters.Providers, total.Provider)) &&
		total.Devices > 0 && total.Devices <= total.Visits && total.Blocked >= 0 && total.Blocked <= total.Visits &&
		total.FirstAt.Nanosecond()%1000 == 0 && total.LastAt.Nanosecond()%1000 == 0 &&
		!total.FirstAt.Before(q.From) && !total.FirstAt.Before(cutoff) &&
		!total.LastAt.Before(total.FirstAt) && total.LastAt.Before(q.Until)
}

func historicalInventoryWebReductionCursorValid(now time.Time, root []byte, job historicalJob, q historicalQuery, cutoff time.Time, cursor historicalInventoryWebReductionCursor) bool {
	if !cursor.Set {
		return cursor.Pending == nil && cursor.After == (historicalInventoryPartTokens{})
	}
	if cursor.Done || cursor.Pending == nil || !historicalInventoryWebTotalValid(*cursor.Pending, q, cutoff) {
		return false
	}
	key, err := historicalInventoryWebTokens(now, root, job.Scope, cursor.Pending.Provider, "00000000-0000-0000-0000-000000000000")
	return err == nil && key.Group == cursor.After.Group
}

func historicalInventoryWebReductionProbeSQL(resume bool) string {
	const start = `SELECT group_token,device_token,checkpoint_index,
 CASE WHEN octet_length(counter_cipher) BETWEEN 29 AND 2076 THEN counter_cipher END
 FROM public.historical_inventory_web_parts WHERE organization_id=$1 AND job_id=$2`
	const order = ` ORDER BY group_token,device_token LIMIT 128`
	if resume {
		return start + ` AND (group_token,device_token)>($3::bytea,$4::bytea)` + order
	}
	return start + order
}

func historicalInventoryWebPartAfter(next, previous historicalInventoryPartTokens) bool {
	if order := bytes.Compare(next.Group[:], previous.Group[:]); order != 0 {
		return order > 0
	}
	return bytes.Compare(next.Device[:], previous.Device[:]) > 0
}

// The caller pins the staged table and an authorized job with a verified
// completion cursor. The cutoff comes from the current server retention policy.
// If it overtakes a contribution, fail the batch; subtracting an expired prefix
// is impossible from its merged counter alone.
func historicalInventoryWebReductionBatchTx(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, q historicalQuery, cutoff time.Time, cursor historicalInventoryWebReductionCursor) (historicalInventoryWebReductionWork, error) {
	var empty historicalInventoryWebReductionWork
	if tx == nil || cutoff.IsZero() || job.State != "running" || job.Pages != 0 || job.Checkpoint == 0 ||
		!historicalInventoryWebPartScope(now, job.Scope, q) ||
		!historicalInventoryWebReductionCursorValid(now, root, job, q, cutoff, cursor) {
		return empty, errHistoricalArtifactEvidence
	}
	if cursor.Done {
		return historicalInventoryWebReductionWork{Next: cursor}, nil
	}
	args := []any{job.Scope.Organization, job.Scope.Job}
	if cursor.Set {
		args = append(args, cursor.After.Group[:], cursor.After.Device[:])
	}
	rows, err := tx.Query(ctx, historicalInventoryWebReductionProbeSQL(cursor.Set), args...)
	if err != nil {
		return empty, err
	}
	defer rows.Close()
	work := historicalInventoryWebReductionWork{Next: cursor}
	if cursor.Pending != nil {
		pending := *cursor.Pending
		work.Next.Pending = &pending
	}
	for rows.Next() {
		var group, device, wire []byte
		var sequence int64
		if err = rows.Scan(&group, &device, &sequence, &wire); err != nil {
			return empty, err
		}
		if len(group) != 32 || len(device) != 32 || sequence < 1 || sequence > int64(job.Checkpoint) || work.Scanned >= 128 {
			return empty, errHistoricalArtifactEvidence
		}
		key := historicalInventoryPartTokens{Group: [32]byte(group), Device: [32]byte(device)}
		if work.Next.Set && !historicalInventoryWebPartAfter(key, work.Next.After) {
			return empty, errHistoricalArtifactEvidence
		}
		part, err := openHistoricalInventoryWebPart(now, root, job.Scope, q, key, uint32(sequence), wire)
		clear(wire)
		if err != nil || part.FirstAt.Before(cutoff) {
			return empty, errHistoricalArtifactEvidence
		}
		total := work.Next.Pending
		if total == nil || work.Next.After.Group != key.Group {
			if total != nil {
				work.Totals = append(work.Totals, *total)
			}
			total = &historicalInventoryWebTotal{Provider: part.Provider, FirstAt: part.FirstAt, LastAt: part.LastAt}
			work.Next.Pending = total
		}
		if total.Provider != part.Provider || total.Visits > math.MaxInt64-part.Visits {
			return empty, errHistoricalArtifactEvidence
		}
		total.Devices++
		total.Visits += part.Visits
		total.Blocked += part.Blocked
		if part.FirstAt.Before(total.FirstAt) {
			total.FirstAt = part.FirstAt
		}
		if part.LastAt.After(total.LastAt) {
			total.LastAt = part.LastAt
		}
		work.Scanned++
		work.Next.After, work.Next.Set = key, true
	}
	if err = rows.Err(); err != nil {
		return empty, err
	}
	if work.Scanned < 128 {
		if work.Next.Pending != nil {
			work.Totals = append(work.Totals, *work.Next.Pending)
		}
		work.Next = historicalInventoryWebReductionCursor{Done: true}
	}
	return work, nil
}

// Read a private bounded reduction frame after the committed source scan.
// Neither its totals nor its cursor are visible to the API. The publication
// stage must persist its own authenticated progress and reauthorize disclosure.
func (s *historicalJobStore) previewHistoricalInventoryWebReduction(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing, cursor historicalInventoryWebReductionCursor) (historicalInventoryWebReductionWork, error) {
	var work historicalInventoryWebReductionWork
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
	if job.Query.Family != "inventory" || job.Pages != 0 || job.Checkpoint == 0 {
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
	_, q, err := decodeHistoricalRequest(now, job, plain)
	clear(plain)
	if err != nil || !historicalInventoryWebScope(q) {
		return work, errHistoricalArtifactEvidence
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	plain, err = openHistoricalArtifact(now, root, scope, job.Cursor)
	if err != nil {
		return work, err
	}
	scanned, err := decodeHistoricalInventoryWebScanCursor(plain, q)
	clear(plain)
	if err != nil || !scanned.Done {
		return work, errHistoricalArtifactEvidence
	}
	if err = pinConversationGlobalSourceNowait(ctx, tx, job.Scope.Organization); err != nil {
		return work, err
	}
	if err = requireHistoricalInventoryWebSource(ctx, tx, role); err != nil {
		return work, err
	}
	cutoff, err := historicalEventReadCutoff(ctx, tx, role)
	if err != nil {
		return work, err
	}
	if _, err = tx.Exec(ctx, `SET LOCAL enable_seqscan=off; SET LOCAL enable_bitmapscan=off; SET LOCAL jit=off`); err != nil {
		return work, err
	}
	return historicalInventoryWebReductionBatchTx(ctx, tx, job, now, root, q, cutoff, cursor)
}
