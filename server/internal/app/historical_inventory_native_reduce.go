package app

import (
	"bytes"
	"context"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

type historicalInventoryNativeTotal struct {
	Application string    `json:"application"`
	Devices     int64     `json:"devices"`
	Instances   int64     `json:"instances"`
	States      uint8     `json:"states"`
	FirstAt     time.Time `json:"first_at"`
	LastAt      time.Time `json:"last_at"`
}

type historicalInventoryNativeReductionCursor struct {
	After   historicalInventoryNativeTokens `json:"after"`
	Set     bool                            `json:"set"`
	Done    bool                            `json:"done"`
	Pending *historicalInventoryNativeTotal `json:"pending,omitempty"`
	Last    historicalInventoryNativeDelta  `json:"last"`
}

type historicalInventoryNativeReductionWork struct {
	Scanned int
	Totals  []historicalInventoryNativeTotal
	Next    historicalInventoryNativeReductionCursor
}

func historicalInventoryNativeTotalValid(t historicalInventoryNativeTotal, q historicalQuery, cutoff time.Time) bool {
	return discoveryID(t.Application) && t.Devices > 0 && t.Devices <= t.Instances && t.States > 0 && t.States < 16 &&
		t.FirstAt.Nanosecond()%1000 == 0 && t.LastAt.Nanosecond()%1000 == 0 &&
		!t.FirstAt.Before(q.From) && !t.FirstAt.Before(cutoff) && !t.LastAt.Before(t.FirstAt) && t.LastAt.Before(q.Until)
}

func historicalInventoryNativeReductionCursorValid(now time.Time, root []byte, job historicalJob, q historicalQuery, cutoff time.Time, c historicalInventoryNativeReductionCursor) bool {
	if !c.Set {
		return c.Pending == nil && c.After == (historicalInventoryNativeTokens{}) && c.Last == (historicalInventoryNativeDelta{})
	}
	if c.Done || c.Pending == nil || !historicalInventoryNativeTotalValid(*c.Pending, q, cutoff) ||
		!validHistoricalInventoryNativeDelta(c.Last, q) || c.Last.FirstAt.Before(cutoff) || c.Last.Application != c.Pending.Application ||
		c.Last.FirstAt.Before(c.Pending.FirstAt) || c.Last.LastAt.After(c.Pending.LastAt) || c.Last.States|c.Pending.States != c.Pending.States {
		return false
	}
	key, err := historicalInventoryNativeAddresses(now, root, job.Scope, c.Last)
	return err == nil && key == c.After
}

func historicalInventoryNativeReductionProbeSQL(resume bool) string {
	const start = `SELECT group_token,device_token,member_token,checkpoint_index,
 CASE WHEN octet_length(counter_cipher) BETWEEN 29 AND 2076 THEN counter_cipher END
 FROM public.historical_inventory_native_parts WHERE organization_id=$1 AND job_id=$2`
	const order = ` ORDER BY group_token,device_token,member_token LIMIT 128`
	if resume {
		return start + ` AND (group_token,device_token,member_token)>($3::bytea,$4::bytea,$5::bytea)` + order
	}
	return start + order
}

func historicalInventoryNativePartAfter(a, b historicalInventoryNativeTokens) bool {
	if n := bytes.Compare(a.Group[:], b.Group[:]); n != 0 {
		return n > 0
	}
	if n := bytes.Compare(a.Device[:], b.Device[:]); n != 0 {
		return n > 0
	}
	return bytes.Compare(a.Member[:], b.Member[:]) > 0
}

// Sorting by application, device and member permits exact distinct counts
// while retaining only one application total and the last member in memory.
func historicalInventoryNativeReductionBatchTx(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, q historicalQuery, cutoff time.Time, c historicalInventoryNativeReductionCursor) (historicalInventoryNativeReductionWork, error) {
	var empty historicalInventoryNativeReductionWork
	if tx == nil || cutoff.IsZero() || job.State != "running" || job.Checkpoint == 0 || !historicalInventoryWebPartScope(now, job.Scope, q) ||
		!historicalInventoryNativeReductionCursorValid(now, root, job, q, cutoff, c) {
		return empty, errHistoricalArtifactEvidence
	}
	if c.Done {
		return historicalInventoryNativeReductionWork{Next: c}, nil
	}
	args := []any{job.Scope.Organization, job.Scope.Job}
	if c.Set {
		args = append(args, c.After.Group[:], c.After.Device[:], c.After.Member[:])
	}
	rows, err := tx.Query(ctx, historicalInventoryNativeReductionProbeSQL(c.Set), args...)
	if err != nil {
		return empty, err
	}
	defer rows.Close()
	work := historicalInventoryNativeReductionWork{Next: c}
	if c.Pending != nil {
		pending := *c.Pending
		work.Next.Pending = &pending
	}
	for rows.Next() {
		var g, d, m, wire []byte
		var sequence int64
		if err = rows.Scan(&g, &d, &m, &sequence, &wire); err != nil {
			return empty, err
		}
		if len(g) != 32 || len(d) != 32 || len(m) != 32 || sequence < 1 || sequence > int64(job.Checkpoint) || work.Scanned >= 128 {
			return empty, errHistoricalArtifactEvidence
		}
		key := historicalInventoryNativeTokens{[32]byte(g), [32]byte(d), [32]byte(m)}
		if work.Next.Set && !historicalInventoryNativePartAfter(key, work.Next.After) {
			return empty, errHistoricalArtifactEvidence
		}
		part, err := openHistoricalInventoryNativePart(now, root, job.Scope, q, key, uint32(sequence), wire)
		clear(wire)
		if err != nil || part.FirstAt.Before(cutoff) {
			return empty, errHistoricalArtifactEvidence
		}
		total := work.Next.Pending
		newGroup := total == nil || key.Group != work.Next.After.Group
		if newGroup {
			if total != nil {
				work.Totals = append(work.Totals, *total)
			}
			total = &historicalInventoryNativeTotal{Application: part.Application, FirstAt: part.FirstAt, LastAt: part.LastAt}
			work.Next.Pending = total
		}
		if total.Application != part.Application || total.Instances == math.MaxInt64 {
			return empty, errHistoricalArtifactEvidence
		}
		if newGroup || key.Device != work.Next.After.Device {
			total.Devices++
		} else if part.Device != work.Next.Last.Device {
			return empty, errHistoricalArtifactEvidence
		}
		total.Instances++
		total.States |= part.States
		if part.FirstAt.Before(total.FirstAt) {
			total.FirstAt = part.FirstAt
		}
		if part.LastAt.After(total.LastAt) {
			total.LastAt = part.LastAt
		}
		work.Next.Last, work.Next.After, work.Next.Set = part, key, true
		work.Scanned++
	}
	if err = rows.Err(); err != nil {
		return empty, err
	}
	if work.Scanned < 128 {
		if work.Next.Pending != nil {
			work.Totals = append(work.Totals, *work.Next.Pending)
		}
		work.Next = historicalInventoryNativeReductionCursor{Done: true}
	}
	return work, nil
}
