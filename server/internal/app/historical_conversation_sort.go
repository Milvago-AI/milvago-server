package app

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"github.com/jackc/pgx/v5"
	"slices"
	"time"
)

// Runs contain only encrypted groups. The database sees bounded run/position
// numbers, never the chronology, device, provider or original conversation key.
type historicalConversationSortPosition struct {
	Pass uint8  `json:"pass"`
	Run  uint64 `json:"run"`
	Row  uint64 `json:"row"`
}

func (p historicalConversationSortPosition) tokens() historicalConversationFactTokens {
	var k historicalConversationFactTokens
	k.Scope[0] = p.Pass
	binary.BigEndian.PutUint64(k.Scope[24:], p.Run)
	binary.BigEndian.PutUint64(k.Event[24:], p.Row)
	return k
}

func historicalConversationSortRoot(now time.Time, root []byte, job historicalArtifactContext) ([]byte, error) {
	if len(root) != 32 || job.Purpose != "request" || job.Index != 0 || job.limit(now) == 0 {
		return nil, errHistoricalArtifactEvidence
	}
	wire, e := json.Marshal(job)
	if e != nil {
		return nil, e
	}
	return hkdf.Key(sha256.New, root, nil, "milvago/history/conversation-sort-root/v1\x00"+string(wire), 32)
}

func historicalConversationSortAAD(job historicalArtifactContext, p historicalConversationSortPosition, n uint32) ([]byte, error) {
	if p.Pass > 40 || p.Run >= 1<<40 || p.Row == 0 || p.Row > 1<<40 || n == 0 {
		return nil, errHistoricalArtifactEvidence
	}
	return json.Marshal(struct {
		Purpose    string                             `json:"purpose"`
		Job        historicalArtifactContext          `json:"job"`
		Position   historicalConversationSortPosition `json:"position"`
		Checkpoint uint32                             `json:"checkpoint"`
	}{"conversation-sort/v1", job, p, n})
}

func sealHistoricalConversationSort(now time.Time, root []byte, job historicalArtifactContext, p historicalConversationSortPosition, n uint32, v historicalConversationRawGroup) ([]byte, error) {
	if !historicalConversationRawGroupValid(v) {
		return nil, errHistoricalArtifactEvidence
	}
	raw, e := historicalConversationRawGroupRoot(now, root, job)
	if e != nil {
		return nil, e
	}
	defer clear(raw)
	k, e := historicalConversationRawGroupTokens(raw, v)
	if e != nil || k.Scope != v.ScopeToken {
		return nil, errHistoricalArtifactEvidence
	}
	key, e := historicalConversationSortRoot(now, root, job)
	if e != nil {
		return nil, e
	}
	defer clear(key)
	aad, e := historicalConversationSortAAD(job, p, n)
	if e != nil {
		return nil, e
	}
	aead, e := historicalArtifactAEAD(key, aad)
	if e != nil {
		return nil, e
	}
	wire, e := json.Marshal(v)
	defer clear(wire)
	if e != nil || len(wire) > historicalConversationFactLimit {
		return nil, errHistoricalArtifactEvidence
	}
	return aead.Seal(nil, nil, wire, aad), nil
}

func openHistoricalConversationSort(now time.Time, root []byte, job historicalArtifactContext, p historicalConversationSortPosition, n uint32, cipher []byte) (historicalConversationRawGroup, error) {
	var empty historicalConversationRawGroup
	if len(cipher) < 29 || len(cipher) > historicalConversationFactLimit+28 {
		return empty, errHistoricalArtifactEvidence
	}
	key, e := historicalConversationSortRoot(now, root, job)
	if e != nil {
		return empty, e
	}
	defer clear(key)
	aad, e := historicalConversationSortAAD(job, p, n)
	if e != nil {
		return empty, e
	}
	aead, e := historicalArtifactAEAD(key, aad)
	if e != nil {
		return empty, e
	}
	wire, e := aead.Open(nil, nil, cipher, aad)
	defer clear(wire)
	if e != nil {
		return empty, errHistoricalArtifactEvidence
	}
	var v historicalConversationRawGroup
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || !historicalConversationRawGroupValid(v) {
		return empty, errHistoricalArtifactEvidence
	}
	canonical, e := json.Marshal(v)
	defer clear(canonical)
	if e != nil || !bytes.Equal(wire, canonical) {
		return empty, errHistoricalArtifactEvidence
	}
	raw, e := historicalConversationRawGroupRoot(now, root, job)
	if e != nil {
		return empty, e
	}
	defer clear(raw)
	k, e := historicalConversationRawGroupTokens(raw, v)
	if e != nil || k.Scope != v.ScopeToken {
		return empty, errHistoricalArtifactEvidence
	}
	return v, nil
}

type historicalConversationSortProgress struct {
	Phase    string                           `json:"phase"`
	Selected historicalEventCursor            `json:"selected"`
	Stage    string                           `json:"stage"`
	After    historicalConversationFactTokens `json:"after"`
	Total    uint64                           `json:"total"`
	Pass     uint8                            `json:"pass"`
	Width    uint64                           `json:"width"`
	Pair     uint64                           `json:"pair"`
	Left     uint64                           `json:"left"`
	Right    uint64                           `json:"right"`
	Written  uint64                           `json:"written"`
	Last     *historicalConversationRawGroup  `json:"last,omitempty"`
}

func (p historicalConversationSortProgress) valid(q historicalQuery) bool {
	if q.Family != "conversations" || p.Phase != "conversation-sort-v1" || !p.Selected.Done || !historicalEventCursorValid(p.Selected, q) || p.Total > 1<<40 || (p.After.Scope == ([32]byte{})) != (p.After.Event == ([32]byte{})) {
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
	return p.Left <= left && p.Right <= right && p.Written == p.Left+p.Right && ((p.Written == 0 && p.Last == nil) || (p.Written > 0 && p.Last != nil && historicalConversationRawGroupValid(*p.Last)))
}

func decodeHistoricalConversationSortProgress(wire []byte, q historicalQuery) (historicalConversationSortProgress, error) {
	var p historicalConversationSortProgress
	if len(wire) == 0 || len(wire) > 16384 {
		return p, errHistoricalArtifactEvidence
	}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || !p.valid(q) {
		return historicalConversationSortProgress{}, errHistoricalArtifactEvidence
	}
	canonical, e := json.Marshal(p)
	defer clear(canonical)
	if e != nil || !bytes.Equal(wire, canonical) {
		return historicalConversationSortProgress{}, errHistoricalArtifactEvidence
	}
	return p, nil
}

func historicalConversationSortOrdered(groups []historicalConversationRawGroup, last *historicalConversationRawGroup) bool {
	for i := range groups {
		v := &groups[i]
		if !historicalConversationRawGroupValid(*v) || last != nil && (historicalConversationRawGroupCompare(*last, *v) >= 0 || last.ScopeToken == v.ScopeToken && last.Scope != v.Scope) {
			return false
		}
		last = v
	}
	return true
}

func mergeHistoricalConversationSortHeads(left, right []historicalConversationRawGroup, last *historicalConversationRawGroup) ([]historicalConversationRawGroup, int, int, error) {
	if len(left) > 64 || len(right) > 64 || !historicalConversationSortOrdered(left, nil) || !historicalConversationSortOrdered(right, nil) {
		return nil, 0, 0, errHistoricalArtifactEvidence
	}
	out := make([]historicalConversationRawGroup, 0, 64)
	a, b := 0, 0
	for len(out) < 64 && (a < len(left) || b < len(right)) {
		var v historicalConversationRawGroup
		if b == len(right) || a < len(left) && historicalConversationRawGroupCompare(left[a], right[b]) < 0 {
			v = left[a]
			a++
		} else {
			v = right[b]
			b++
		}
		out = append(out, v)
	}
	if !historicalConversationSortOrdered(out, last) {
		return nil, 0, 0, errHistoricalArtifactEvidence
	}
	return out, a, b, nil
}

func historicalConversationSortRun(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, pass uint8, run, after, count uint64) ([]historicalConversationRawGroup, int64, error) {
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
	out := make([]historicalConversationRawGroup, 0, count)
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
		v, e := openHistoricalConversationSort(now, root, job.Scope, pos, n, wire)
		if e != nil {
			return nil, 0, e
		}
		out = append(out, v)
		charge += int64(len(wire) + historicalConversationFactCharge)
	}
	if e = rows.Err(); e != nil {
		return nil, 0, e
	}
	if uint64(len(out)) != count || !historicalConversationSortOrdered(out, nil) {
		return nil, 0, errHistoricalArtifactEvidence
	}
	return out, charge, nil
}

func historicalConversationSortRawBatch(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, after historicalConversationFactTokens) ([]historicalConversationRawGroup, historicalConversationFactTokens, error) {
	key, e := historicalConversationRawGroupRoot(now, root, job.Scope)
	if e != nil {
		return nil, after, e
	}
	defer clear(key)
	rows, e := tx.Query(ctx, `SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_raw_groups WHERE organization_id=$1 AND job_id=$2 AND (scope_token,event_token)>($3::bytea,$4::bytea) ORDER BY scope_token,event_token LIMIT 128`, job.Scope.Organization, job.Scope.Job, after.Scope[:], after.Event[:])
	if e != nil {
		return nil, after, e
	}
	defer rows.Close()
	out := make([]historicalConversationRawGroup, 0, 128)
	next := after
	for rows.Next() {
		var a, b, wire []byte
		var n uint32
		if e = rows.Scan(&a, &b, &n, &wire); e != nil {
			return nil, after, e
		}
		if len(a) != 32 || len(b) != 32 || n == 0 || n > job.Checkpoint || len(out) >= 128 {
			return nil, after, errHistoricalArtifactEvidence
		}
		k := historicalConversationFactTokens{[32]byte(a), [32]byte(b)}
		v, e := openHistoricalConversationRawGroup(now, key, job.Scope, k, n, wire)
		if e != nil {
			return nil, after, e
		}
		out = append(out, v)
		next = k
	}
	if e = rows.Err(); e != nil {
		return nil, after, e
	}
	slices.SortFunc(out, historicalConversationRawGroupCompare)
	if !historicalConversationSortOrdered(out, nil) {
		return nil, after, errHistoricalArtifactEvidence
	}
	return out, next, nil
}

func writeHistoricalConversationSortRun(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, pass uint8, run, after uint64, groups []historicalConversationRawGroup) (int64, error) {
	if len(groups) > 128 || after > 1<<40 || uint64(len(groups)) > 1<<40-after || job.Checkpoint == ^uint32(0) || !historicalConversationSortOrdered(groups, nil) {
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
		wire, e := sealHistoricalConversationSort(now, root, job.Scope, pos, job.Checkpoint+1, v)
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

func deleteHistoricalConversationSortRun(ctx context.Context, tx pgx.Tx, job historicalJob, pass uint8, run, after, count uint64) (int64, error) {
	if count == 0 {
		return 0, nil
	}
	if count > 64 {
		return 0, errHistoricalArtifactEvidence
	}
	lo := (historicalConversationSortPosition{pass, run, after}).tokens()
	hi := (historicalConversationSortPosition{pass, run, after + count}).tokens()
	var n, charge int64
	e := tx.QueryRow(ctx, `WITH removed AS(DELETE FROM public.historical_conversation_sort_runs WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token>$4 AND event_token<=$5 RETURNING octet_length(fact_cipher)+128 AS charge) SELECT count(*),coalesce(sum(charge),0) FROM removed`, job.Scope.Organization, job.Scope.Job, lo.Scope[:], lo.Event[:], hi.Event[:]).Scan(&n, &charge)
	if e != nil {
		return 0, e
	}
	if n != int64(count) {
		return 0, errHistoricalArtifactEvidence
	}
	return charge, nil
}

func (s *historicalJobStore) advanceHistoricalConversationSort(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalConversationScanWork, error) {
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
	if present, e := lockHistoricalConversationRawGroups(ctx, tx); e != nil || !present {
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
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	wire, e = openHistoricalArtifact(now, root, scope, job.Cursor)
	if e != nil {
		return empty, e
	}
	p, e := decodeHistoricalConversationSortProgress(wire, q)
	if e != nil {
		previous, e := decodeHistoricalConversationDLPRollupProgress(wire, q)
		if e != nil || !previous.Done {
			clear(wire)
			return empty, errHistoricalArtifactEvidence
		}
		p = historicalConversationSortProgress{Phase: "conversation-sort-v1", Stage: "runs", Width: 128, Selected: previous.Selected}
	}
	clear(wire)
	if p.Stage == "done" {
		return historicalConversationScanWork{ScanComplete: true}, nil
	}
	var groups []historicalConversationRawGroup
	var delta int64
	scanned := 0
	if p.Stage == "runs" {
		var next historicalConversationFactTokens
		groups, next, e = historicalConversationSortRawBatch(ctx, tx, job, now, root, p.After)
		if e != nil {
			return empty, e
		}
		if p.Total > 1<<40-uint64(len(groups)) {
			return empty, errHistoricalArtifactEvidence
		}
		delta, e = writeHistoricalConversationSortRun(ctx, tx, job, now, root, 0, p.Total/128, 0, groups)
		if e != nil {
			return empty, e
		}
		p.After = next
		p.Total += uint64(len(groups))
		scanned = len(groups)
		if len(groups) < 128 {
			p.Stage = "merge"
			if p.Total <= 128 {
				p.Stage = "done"
			}
		}
	} else {
		leftCount := min(p.Width, p.Total-p.Pair*p.Width)
		rightCount := min(p.Width, p.Total-p.Pair*p.Width-leftCount)
		left, _, e := historicalConversationSortRun(ctx, tx, job, now, root, p.Pass, p.Pair, p.Left, min(uint64(64), leftCount-p.Left))
		if e != nil {
			return empty, e
		}
		right, _, e := historicalConversationSortRun(ctx, tx, job, now, root, p.Pass, p.Pair+1, p.Right, min(uint64(64), rightCount-p.Right))
		if e != nil {
			return empty, e
		}
		var a, b int
		groups, a, b, e = mergeHistoricalConversationSortHeads(left, right, p.Last)
		if e != nil || len(groups) == 0 {
			return empty, errHistoricalArtifactEvidence
		}
		delta, e = writeHistoricalConversationSortRun(ctx, tx, job, now, root, p.Pass+1, p.Pair/2, p.Written, groups)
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
		last := groups[len(groups)-1]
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
