package app

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/jackc/pgx/v5"
	"slices"
	"time"
)

type historicalConversationOutputSortProgress struct {
	Kind     string                             `json:"kind"`
	Phase    string                             `json:"phase"`
	Selected historicalEventCursor              `json:"selected"`
	Stage    string                             `json:"stage"`
	After    historicalConversationFactTokens   `json:"after"`
	Earliest time.Time                          `json:"earliest"`
	Expected uint64                             `json:"expected,omitempty"`
	Total    uint64                             `json:"total"`
	Pass     uint8                              `json:"pass"`
	Width    uint64                             `json:"width"`
	Pair     uint64                             `json:"pair"`
	Left     uint64                             `json:"left"`
	Right    uint64                             `json:"right"`
	Written  uint64                             `json:"written"`
	Last     *historicalConversationOutputOrder `json:"last,omitempty"`
}

func (p historicalConversationOutputSortProgress) valid(q historicalQuery) bool {
	empty := p.Total == 0
	if p.Kind == "headers" {
		empty = p.Expected == 0
	}
	if !historicalConversationEarliestValid(p.Earliest, q, empty) {
		return false
	}
	if (p.Kind != "members" && p.Kind != "headers") || q.Family != "conversations" || p.Phase != "conversation-output-sort-v1" || !p.Selected.Done || !historicalEventCursorValid(p.Selected, q) || p.Expected > 1<<40 || (p.Kind == "members" && p.Expected != 0) || (p.Kind == "headers" && p.Total > p.Expected) || p.Total > 1<<40 || (p.After.Scope == ([32]byte{})) != (p.After.Event == ([32]byte{})) {
		return false
	}
	if p.Stage == "runs" {
		return p.Pass == 0 && p.Width == 128 && p.Pair == 0 && p.Left == 0 && p.Right == 0 && p.Written == 0 && p.Last == nil && p.Total%128 == 0
	}
	if p.Pass > 33 || p.Width != uint64(128)<<p.Pass {
		return false
	}
	if p.Stage == "done" {
		return p.Width >= p.Total && p.Pair == 0 && p.Left == 0 && p.Right == 0 && p.Written == 0 && p.Last == nil
	}
	if p.Stage != "merge" || p.Width >= p.Total || p.Pair%2 != 0 || p.Pair > (p.Total-1)/p.Width {
		return false
	}
	left := min(p.Width, p.Total-p.Pair*p.Width)
	right := min(p.Width, p.Total-p.Pair*p.Width-left)
	return p.Left <= left && p.Right <= right && p.Written == p.Left+p.Right && ((p.Written == 0 && p.Last == nil) || (p.Written > 0 && p.Last != nil && historicalConversationOutputOrderValid(*p.Last, q, p.Kind)))
}

func decodeHistoricalConversationOutputSortProgress(wire []byte, q historicalQuery) (historicalConversationOutputSortProgress, error) {
	var p historicalConversationOutputSortProgress
	if len(wire) == 0 || len(wire) > 16384 {
		return p, errHistoricalArtifactEvidence
	}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || !p.valid(q) {
		return historicalConversationOutputSortProgress{}, errHistoricalArtifactEvidence
	}
	canonical, e := json.Marshal(p)
	defer clear(canonical)
	if e != nil || !bytes.Equal(wire, canonical) {
		return historicalConversationOutputSortProgress{}, errHistoricalArtifactEvidence
	}
	return p, nil
}

func (c *historicalConversationOutputCodec) readRun(ctx context.Context, tx pgx.Tx, job historicalJob, pass uint8, run, after, count uint64) ([]historicalConversationOutputRow, int64, error) {
	if count > 64 || after > 1<<40 || count > 1<<40-after {
		return nil, 0, errHistoricalArtifactEvidence
	}
	if count == 0 {
		return nil, 0, nil
	}
	k := (historicalConversationSortPosition{Pass: pass, Run: run, Row: after}).tokens()
	rows, e := tx.Query(ctx, `SELECT event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_sort_runs WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token>$4 ORDER BY event_token LIMIT $5`, job.Scope.Organization, job.Scope.Job, k.Scope[:], k.Event[:], int(count))
	if e != nil {
		return nil, 0, e
	}
	defer rows.Close()
	out := make([]historicalConversationOutputRow, 0, count)
	var charge int64
	for rows.Next() {
		var token, wire []byte
		var n uint32
		if e = rows.Scan(&token, &n, &wire); e != nil {
			return nil, 0, e
		}
		pos := historicalConversationSortPosition{pass, run, after + uint64(len(out)) + 1}
		exact := pos.tokens()
		if !bytes.Equal(token, exact.Event[:]) || n == 0 || n > job.Checkpoint {
			return nil, 0, errHistoricalArtifactEvidence
		}
		v, e := c.open(pos, n, wire)
		if e != nil {
			return nil, 0, e
		}
		out = append(out, v)
		charge += int64(len(wire) + historicalConversationFactCharge)
	}
	if e = rows.Err(); e != nil {
		return nil, 0, e
	}
	if uint64(len(out)) != count || !c.ordered(out, nil) {
		return nil, 0, errHistoricalArtifactEvidence
	}
	return out, charge, nil
}

func (c *historicalConversationOutputCodec) writeRun(ctx context.Context, tx pgx.Tx, job historicalJob, pass uint8, run, after uint64, groups []historicalConversationOutputRow) (int64, error) {
	if len(groups) > 128 || after > 1<<40 || uint64(len(groups)) > 1<<40-after || job.Checkpoint == ^uint32(0) || !c.ordered(groups, nil) {
		return 0, errHistoricalArtifactEvidence
	}
	if len(groups) == 0 {
		return 0, nil
	}
	scopes, events, wires := make([][]byte, len(groups)), make([][]byte, len(groups)), make([][]byte, len(groups))
	var charge int64
	for i, v := range groups {
		pos := historicalConversationSortPosition{pass, run, after + uint64(i) + 1}
		k := pos.tokens()
		wire, e := c.seal(pos, job.Checkpoint+1, v)
		if e != nil {
			return 0, e
		}
		scopes[i], events[i], wires[i] = k.Scope[:], k.Event[:], wire
		charge += int64(len(wire) + historicalConversationFactCharge)
	}
	changed, e := tx.Exec(ctx, `INSERT INTO public.historical_conversation_sort_runs(organization_id,job_id,scope_token,event_token,checkpoint_index,fact_cipher) SELECT $1::uuid,$2::uuid,w.scope_token,w.event_token,$5::bigint,w.fact_cipher FROM unnest($3::bytea[],$4::bytea[],$6::bytea[])w(scope_token,event_token,fact_cipher)`, job.Scope.Organization, job.Scope.Job, scopes, events, int64(job.Checkpoint+1), wires)
	if e != nil {
		return 0, e
	}
	if changed.RowsAffected() != int64(len(groups)) {
		return 0, errHistoricalArtifactEvidence
	}
	return charge, nil
}

func (s *historicalJobStore) advanceHistoricalConversationOutputSort(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing, kind string) (historicalConversationScanWork, error) {
	var empty historicalConversationScanWork
	if s == nil || ring == nil {
		return empty, errHistoricalArtifactEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, e := s.beginAuthorizedFrame(ctx, claimed, role)
	if e != nil {
		return empty, e
	}
	defer rollbackReadmodelWork(tx)
	job, now, e := historicalFrameJob(ctx, tx, claimed)
	if e != nil {
		return empty, e
	}
	if job.Query.Family != "conversations" || job.Pages != 0 || job.Checkpoint == 0 || job.Checkpoint == ^uint32(0) {
		return empty, errHistoricalArtifactEvidence
	}
	if present, e := lockHistoricalConversationSortRuns(ctx, tx); e != nil || !present {
		if e != nil {
			return empty, e
		}
		return empty, errHistoricalArtifactEvidence
	}
	ring.mu.RLock()
	defer ring.mu.RUnlock()
	root := ring.keys[job.Scope.KeyID]
	wire, e := openHistoricalArtifact(now, root, job.Scope, job.Request)
	if e != nil {
		return empty, e
	}
	_, q, e := decodeHistoricalRequest(now, job, wire)
	clear(wire)
	if e != nil {
		return empty, e
	}
	codec, e := newHistoricalConversationOutputCodec(now, root, job.Scope, q, kind)
	if e != nil {
		return empty, e
	}
	defer codec.clear()
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	wire, e = openHistoricalArtifact(now, root, scope, job.Cursor)
	if e != nil {
		return empty, e
	}
	p, e := decodeHistoricalConversationOutputSortProgress(wire, q)
	if e != nil {
		var selected historicalEventCursor
		var expected uint64
		var earliest time.Time
		if kind == "members" {
			previous, e := decodeHistoricalConversationCanonicalProgress(wire, q)
			if e != nil || !previous.Done {
				clear(wire)
				return empty, errHistoricalArtifactEvidence
			}
			selected = previous.Selected
		} else {
			previous, e := decodeHistoricalConversationMemberProgress(wire, q)
			if e != nil || !previous.Done {
				clear(wire)
				return empty, errHistoricalArtifactEvidence
			}
			selected, expected, earliest = previous.Selected, previous.Groups, previous.Earliest
		}
		var occupied bool
		if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.historical_conversation_sort_runs WHERE organization_id=$1 AND job_id=$2)`, job.Scope.Organization, job.Scope.Job).Scan(&occupied); e != nil || occupied {
			clear(wire)
			return empty, errHistoricalArtifactEvidence
		}
		p = historicalConversationOutputSortProgress{Phase: "conversation-output-sort-v1", Kind: kind, Stage: "runs", Width: 128, Selected: selected, Expected: expected, Earliest: earliest}
	}

	clear(wire)
	if p.Kind != kind {
		return empty, errHistoricalArtifactEvidence
	}
	if p.Stage == "done" {
		return historicalConversationScanWork{ScanComplete: true}, nil
	}
	var groups []historicalConversationOutputRow
	var delta int64
	scanned := 0
	if p.Stage == "runs" {
		var next historicalConversationFactTokens
		groups, next, e = codec.source(ctx, tx, job, p.After)
		if e != nil {
			return empty, e
		}
		slices.SortFunc(groups, codec.compare)
		if !codec.ordered(groups, nil) {
			return empty, errHistoricalArtifactEvidence
		}
		if kind == "members" {
			for _, row := range groups {
				at := row.Member.Fact.At
				if p.Earliest.IsZero() || at.Before(p.Earliest) {
					p.Earliest = at
				}
			}
		}
		if p.Total > 1<<40-uint64(len(groups)) {
			return empty, errHistoricalArtifactEvidence
		}
		delta, e = codec.writeRun(ctx, tx, job, 0, p.Total/128, 0, groups)
		if e != nil {
			return empty, e
		}
		p.After = next
		p.Total += uint64(len(groups))
		scanned = len(groups)
		if len(groups) < 128 {
			if kind == "headers" && p.Total != p.Expected {
				return empty, errHistoricalArtifactEvidence
			}
			p.Stage = "merge"
			if p.Total <= 128 {
				p.Stage = "done"
			}
		}
	} else {
		leftCount := min(p.Width, p.Total-p.Pair*p.Width)
		rightCount := min(p.Width, p.Total-p.Pair*p.Width-leftCount)
		left, _, e := codec.readRun(ctx, tx, job, p.Pass, p.Pair, p.Left, min(uint64(64), leftCount-p.Left))
		if e != nil {
			return empty, e
		}
		right, _, e := codec.readRun(ctx, tx, job, p.Pass, p.Pair+1, p.Right, min(uint64(64), rightCount-p.Right))
		if e != nil {
			return empty, e
		}
		var a, b int
		groups, a, b, e = codec.merge(left, right, p.Last)
		if e != nil || len(groups) == 0 {
			return empty, errHistoricalArtifactEvidence
		}
		delta, e = codec.writeRun(ctx, tx, job, p.Pass+1, p.Pair/2, p.Written, groups)
		if e != nil {
			return empty, e
		}
		removed, e := deleteHistoricalConversationSortRun(ctx, tx, job, p.Pass, p.Pair, p.Left, uint64(a))
		if e != nil {
			return empty, e
		}
		delta -= removed
		removed, e = deleteHistoricalConversationSortRun(ctx, tx, job, p.Pass, p.Pair+1, p.Right, uint64(b))
		if e != nil {
			return empty, e
		}
		delta -= removed
		scanned = len(left) + len(right)
		p.Left += uint64(a)
		p.Right += uint64(b)
		p.Written += uint64(len(groups))
		last := groups[len(groups)-1].order(kind)
		p.Last = &last
		if p.Left == leftCount && p.Right == rightCount {
			p.Pair += 2
			p.Left, p.Right, p.Written = 0, 0, 0
			p.Last = nil
		}
		if p.Pair > (p.Total-1)/p.Width {
			p.Pass++
			p.Width *= 2
			p.Pair = 0
			if p.Width >= p.Total {
				p.Stage = "done"
			}
		}
	}
	if !p.valid(q) {
		return empty, errHistoricalArtifactEvidence
	}
	if delta > job.Reserved-job.Used {
		return empty, errHistoricalJobQuota
	}
	changed, e := tx.Exec(ctx, `UPDATE public.historical_jobs SET used_bytes=used_bytes+$5 WHERE organization_id=$1 AND job_id=$2 AND state='running' AND lease_id=$3 AND checkpoint_index=$4 AND lease_until>clock_timestamp() AND expires_at>clock_timestamp() AND used_bytes+$5 BETWEEN 0 AND reserved_bytes`, job.Scope.Organization, job.Scope.Job, job.Lease, int64(job.Checkpoint), delta)
	if e != nil {
		return empty, e
	}
	if changed.RowsAffected() != 1 {
		return empty, errHistoricalArtifactEvidence
	}
	wire, e = json.Marshal(p)
	if e != nil {
		return empty, e
	}
	defer clear(wire)
	scope.Index = job.Checkpoint + 1
	checkpoint, e := sealHistoricalArtifact(now, root, scope, wire)
	if e != nil {
		return empty, e
	}
	if e = s.publishBatchTx(ctx, tx, job.Scope, job.Lease, historicalBatch{Checkpoint: job.Checkpoint, Cursor: checkpoint}); e != nil {
		return empty, e
	}
	changed, e = tx.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=least(expires_at,clock_timestamp()+interval '30 seconds') WHERE organization_id=$1 AND job_id=$2 AND state='running' AND lease_id=$3 AND expires_at>clock_timestamp()`, job.Scope.Organization, job.Scope.Job, job.Lease)
	if e != nil {
		return empty, e
	}
	if changed.RowsAffected() != 1 {
		return empty, errHistoricalArtifactEvidence
	}
	if e = tx.Commit(ctx); e != nil {
		return empty, e
	}
	return historicalConversationScanWork{Scanned: scanned, Stored: len(groups), ScanComplete: p.Stage == "done"}, nil
}
