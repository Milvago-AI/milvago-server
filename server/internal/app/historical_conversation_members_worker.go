package app

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

type historicalConversationClosedMembers struct {
	Group  historicalConversationFactTokens
	Counts historicalConversationCounts
}

// Completeness is proved against every selected canonical counter, including
// labels, extrema and the earlier deduplicated DLP evidence. A missing DLP
// marker must never turn a positive canonical count into an unattributed row.
func writeHistoricalConversationMemberProofs(ctx context.Context, tx pgx.Tx, job historicalJob, c *historicalConversationMemberCodec, closed []historicalConversationClosedMembers) (int64, error) {
	if len(closed) > 65 {
		return 0, errHistoricalArtifactEvidence
	}
	if len(closed) == 0 {
		return 0, nil
	}
	scopes, events := make([][]byte, len(closed)), make([][]byte, len(closed))
	expected := map[historicalConversationFactTokens]historicalConversationClosedMembers{}
	for i, v := range closed {
		if _, exists := expected[v.Group]; exists || !historicalConversationCountsValid(v.Counts, c.output.q) {
			return 0, errHistoricalArtifactEvidence
		}
		k, e := historicalConversationRawGroupAddress(c.output.raw, v.Counts.Scope, v.Counts.Key)
		if e != nil || k != v.Group {
			return 0, errHistoricalArtifactEvidence
		}
		expected[k] = v
		scopes[i], events[i] = k.Scope[:], k.Event[:]
	}
	rows, e := tx.Query(ctx, `SELECT v.scope_token,v.event_token,v.checkpoint_index,v.fact_cipher FROM unnest($3::bytea[],$4::bytea[])w(scope_token,event_token) JOIN LATERAL(SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_canonical_counts WHERE organization_id=$1 AND job_id=$2 AND scope_token=w.scope_token AND event_token=w.event_token OFFSET 0)v ON true`, job.Scope.Organization, job.Scope.Job, scopes, events)
	if e != nil {
		return 0, e
	}
	proofs := map[historicalConversationFactTokens]*historicalConversationMemberProof{}
	for rows.Next() {
		var a, b, wire []byte
		var n uint32
		if e = rows.Scan(&a, &b, &n, &wire); e != nil {
			rows.Close()
			return 0, e
		}
		if len(a) != 32 || len(b) != 32 || n == 0 || n > job.Checkpoint {
			rows.Close()
			return 0, errHistoricalArtifactEvidence
		}
		k := historicalConversationFactTokens{[32]byte(a), [32]byte(b)}
		want, ok := expected[k]
		canonical, e := openHistoricalConversationCanonicalCounts(c.output.now, c.output.master, job.Scope, c.output.q, k, n, wire)
		if e != nil || !ok || proofs[k] != nil || !historicalConversationDLPCountCurrent(canonical, c.output.now) {
			rows.Close()
			return 0, errHistoricalArtifactEvidence
		}
		actual, e := historicalConversationMemberDigest(want.Counts)
		if e != nil {
			rows.Close()
			return 0, e
		}
		digest, e := historicalConversationMemberDigest(canonical)
		if e != nil || actual != digest || canonical.Members != want.Counts.Members || canonical.Counted != want.Counts.Counted {
			rows.Close()
			return 0, errHistoricalArtifactEvidence
		}
		proofs[k] = &historicalConversationMemberProof{canonical.Members, canonical.Counted, digest}
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return 0, e
	}
	if len(proofs) != len(closed) {
		return 0, errHistoricalArtifactEvidence
	}
	rows, e = tx.Query(ctx, `SELECT v.scope_token,v.event_token,v.checkpoint_index,v.fact_cipher FROM unnest($3::bytea[],$4::bytea[])w(scope_token,event_token) JOIN LATERAL(SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_aliases WHERE organization_id=$1 AND job_id=$2 AND scope_token=w.scope_token AND event_token=w.event_token OFFSET 0)v ON true`, job.Scope.Organization, job.Scope.Job, scopes, events)
	if e != nil {
		return 0, e
	}
	ciphers := map[historicalConversationFactTokens][]byte{}
	var delta int64
	for rows.Next() {
		var a, b, wire []byte
		var n uint32
		if e = rows.Scan(&a, &b, &n, &wire); e != nil {
			rows.Close()
			return 0, e
		}
		if len(a) != 32 || len(b) != 32 || n == 0 || n > job.Checkpoint {
			rows.Close()
			return 0, errHistoricalArtifactEvidence
		}
		k := historicalConversationFactTokens{[32]byte(a), [32]byte(b)}
		want, ok := expected[k]
		alias, e := openHistoricalConversationAlias(c.output.now, c.output.master, job.Scope, k, n, wire)
		if e != nil || !ok || ciphers[k] != nil || alias.Scope != want.Counts.Scope || alias.Initial != want.Counts.Key || alias.Canonical != alias.Initial || alias.MemberProof != nil {
			rows.Close()
			return 0, errHistoricalArtifactEvidence
		}
		alias.MemberProof = proofs[k]
		exact, sealed, e := sealHistoricalConversationAlias(c.output.now, c.output.master, job.Scope, job.Checkpoint+1, alias)
		if e != nil || exact != k {
			rows.Close()
			return 0, errHistoricalArtifactEvidence
		}
		ciphers[k] = sealed
		delta += int64(len(sealed) - len(wire))
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return 0, e
	}
	if len(ciphers) != len(closed) {
		return 0, errHistoricalArtifactEvidence
	}
	values := make([][]byte, len(closed))
	for i, v := range closed {
		values[i] = ciphers[v.Group]
	}
	changed, e := tx.Exec(ctx, `UPDATE public.historical_conversation_aliases old SET checkpoint_index=$5,fact_cipher=w.fact_cipher FROM unnest($3::bytea[],$4::bytea[],$6::bytea[])w(scope_token,event_token,fact_cipher) WHERE old.organization_id=$1 AND old.job_id=$2 AND old.scope_token=w.scope_token AND old.event_token=w.event_token AND old.checkpoint_index<$5`, job.Scope.Organization, job.Scope.Job, scopes, events, int64(job.Checkpoint+1), values)
	if e != nil {
		return 0, e
	}
	if changed.RowsAffected() != int64(len(closed)) {
		return 0, errHistoricalArtifactEvidence
	}
	return delta, nil
}

func requireHistoricalConversationMemberProofs(ctx context.Context, tx pgx.Tx, job historicalJob, now time.Time, root []byte, q historicalQuery, parts []historicalConversationCounts) error {
	if len(parts) > 128 {
		return errHistoricalArtifactEvidence
	}
	if e := requireHistoricalConversationMembers(ctx, tx); e != nil {
		return e
	}
	if len(parts) == 0 {
		return nil
	}
	scopes, events := make([][]byte, len(parts)), make([][]byte, len(parts))
	expected := map[historicalConversationFactTokens]historicalConversationCounts{}
	for i, v := range parts {
		k, e := historicalConversationCountsAddress(now, root, job.Scope, v)
		if e != nil {
			return e
		}
		if _, ok := expected[k]; ok {
			return errHistoricalArtifactEvidence
		}
		expected[k] = v
		scopes[i], events[i] = k.Scope[:], k.Event[:]
	}
	rows, e := tx.Query(ctx, `SELECT v.scope_token,v.event_token,v.checkpoint_index,v.fact_cipher FROM unnest($3::bytea[],$4::bytea[])w(scope_token,event_token) JOIN LATERAL(SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_aliases WHERE organization_id=$1 AND job_id=$2 AND scope_token=w.scope_token AND event_token=w.event_token OFFSET 0)v ON true`, job.Scope.Organization, job.Scope.Job, scopes, events)
	if e != nil {
		return e
	}
	defer rows.Close()
	seen := map[historicalConversationFactTokens]bool{}
	for rows.Next() {
		var a, b, wire []byte
		var n uint32
		if e = rows.Scan(&a, &b, &n, &wire); e != nil {
			return e
		}
		if len(a) != 32 || len(b) != 32 || n == 0 || n > job.Checkpoint {
			return errHistoricalArtifactEvidence
		}
		k := historicalConversationFactTokens{[32]byte(a), [32]byte(b)}
		want, ok := expected[k]
		alias, e := openHistoricalConversationAlias(now, root, job.Scope, k, n, wire)
		if e != nil || !ok || seen[k] || alias.MemberProof == nil || alias.Scope != want.Scope || alias.Initial != want.Key || alias.Canonical != want.Key || alias.MemberProof.Members != want.Members || alias.MemberProof.Counted != want.Counted {
			return errHistoricalArtifactEvidence
		}
		digest, e := historicalConversationMemberDigest(want)
		if e != nil || digest != alias.MemberProof.Digest {
			return errHistoricalArtifactEvidence
		}
		seen[k] = true
	}
	if e = rows.Err(); e != nil {
		return e
	}
	if len(seen) != len(parts) {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func (s *historicalJobStore) advanceHistoricalConversationMembers(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalConversationScanWork, error) {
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
	if present, e := lockHistoricalConversationMembers(ctx, tx); e != nil || !present {
		if e != nil {
			return empty, e
		}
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
	c, e := newHistoricalConversationMemberCodec(now, root, job.Scope, q)
	if e != nil {
		return empty, e
	}
	defer c.clear()
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	wire, e = openHistoricalArtifact(now, root, scope, job.Cursor)
	if e != nil {
		return empty, e
	}
	p, e := decodeHistoricalConversationMemberProgress(wire, q)
	if e != nil {
		previous, e := decodeHistoricalConversationOutputSortProgress(wire, q)
		if e != nil || previous.Kind != "members" || previous.Stage != "done" {
			clear(wire)
			return empty, errHistoricalArtifactEvidence
		}
		p = historicalConversationMemberProgress{Phase: "conversation-members-v1", Selected: previous.Selected, Pass: previous.Pass, Total: previous.Total, Earliest: previous.Earliest}
	}
	clear(wire)
	if p.Done {
		return historicalConversationScanWork{ScanComplete: true}, nil
	}
	if p.Fold != nil {
		k, e := historicalConversationRawGroupAddress(c.output.raw, p.Fold.Scope, p.Fold.Key)
		if e != nil || k != p.Group {
			return empty, errHistoricalArtifactEvidence
		}
	}
	items, _, e := c.output.readRun(ctx, tx, job, p.Pass, 0, p.Read, min(uint64(64), p.Total-p.Read))
	if e != nil {
		return empty, e
	}
	if !c.output.ordered(items, p.Last) {
		return empty, errHistoricalArtifactEvidence
	}
	closed := make([]historicalConversationClosedMembers, 0, 65)
	scopes, events, ciphers := make([][]byte, len(items)), make([][]byte, len(items)), make([][]byte, len(items))
	var delta int64
	for i, row := range items {
		if p.Fold != nil && p.Group != row.Group {
			closed = append(closed, historicalConversationClosedMembers{p.Group, *p.Fold})
			p.Groups++
			p.Group = historicalConversationFactTokens{}
			p.Ordinal = 0
			p.Fold = nil
		}
		member := row.Member
		partial := historicalConversationCountsFromFact(historicalConversationResolvedFact{Fact: member.Fact, InitialKey: member.Key, AttachmentOnly: !member.Counted}, row.Group.Scope)
		if member.DLP != nil {
			if !member.DLP.Until.After(c.output.now) {
				return empty, errHistoricalArtifactEvidence
			}
			if member.Counted {
				partial.DLPEvents = 1
				partial.DLPValidUntil = member.DLP.Until
			}
		}
		if !historicalConversationCountsValid(partial, q) {
			return empty, errHistoricalArtifactEvidence
		}
		if p.Fold == nil {
			p.Group = row.Group
			p.Fold = &partial
		} else {
			merged, e := mergeHistoricalConversationCounts(*p.Fold, partial, q)
			if e != nil {
				return empty, e
			}
			p.Fold = &merged
		}
		p.Ordinal++
		k, e := historicalConversationMemberAddress(row.Group, p.Ordinal)
		if e != nil {
			return empty, e
		}
		sealed, e := c.seal(row.Group, p.Ordinal, job.Checkpoint+1, row)
		if e != nil {
			return empty, e
		}
		scopes[i], events[i], ciphers[i] = k.Scope[:], k.Event[:], sealed
		delta += int64(len(sealed) + historicalConversationFactCharge)
		last := row.order("members")
		p.Last = &last
	}
	if len(items) > 0 {
		tag, e := tx.Exec(ctx, `INSERT INTO public.historical_conversation_members(organization_id,job_id,scope_token,event_token,checkpoint_index,fact_cipher) SELECT $1::uuid,$2::uuid,w.scope_token,w.event_token,$5::bigint,w.fact_cipher FROM unnest($3::bytea[],$4::bytea[],$6::bytea[])w(scope_token,event_token,fact_cipher)`, job.Scope.Organization, job.Scope.Job, scopes, events, int64(job.Checkpoint+1), ciphers)
		if e != nil {
			return empty, e
		}
		if tag.RowsAffected() != int64(len(items)) {
			return empty, errHistoricalArtifactEvidence
		}
	}
	removed, e := deleteHistoricalConversationSortRun(ctx, tx, job, p.Pass, 0, p.Read, uint64(len(items)))
	if e != nil {
		return empty, e
	}
	delta -= removed
	p.Read += uint64(len(items))
	p.Done = p.Read == p.Total
	if p.Done {
		if p.Fold != nil {
			closed = append(closed, historicalConversationClosedMembers{p.Group, *p.Fold})
			p.Groups++
		}
		p.Fold = nil
		p.Last = nil
		p.Ordinal = 0
		p.Group = historicalConversationFactTokens{}
	}
	proofCharge, e := writeHistoricalConversationMemberProofs(ctx, tx, job, c, closed)
	if e != nil {
		return empty, e
	}
	delta += proofCharge
	if e = historicalConversationChargeTx(ctx, tx, job, delta); e != nil {
		return empty, e
	}
	wire, e = historicalConversationCursorJSON(p)
	if e != nil {
		return empty, e
	}
	defer clear(wire)
	if _, e = decodeHistoricalConversationMemberProgress(wire, q); e != nil {
		return empty, e
	}
	scope.Index = job.Checkpoint + 1
	checkpoint, e := sealHistoricalArtifact(now, root, scope, wire)
	if e != nil {
		return empty, e
	}
	if e = s.publishBatchTx(ctx, tx, job.Scope, job.Lease, historicalBatch{Checkpoint: job.Checkpoint, Cursor: checkpoint}); e != nil {
		return empty, e
	}
	tag, e := tx.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=least(expires_at,clock_timestamp()+interval '30 seconds') WHERE organization_id=$1 AND job_id=$2 AND state='running' AND lease_id=$3 AND expires_at>clock_timestamp()`, job.Scope.Organization, job.Scope.Job, job.Lease)
	if e != nil {
		return empty, e
	}
	if tag.RowsAffected() != 1 {
		return empty, errHistoricalArtifactEvidence
	}
	if e = tx.Commit(ctx); e != nil {
		return empty, e
	}
	return historicalConversationScanWork{Scanned: len(items), Stored: len(items), ScanComplete: p.Done}, nil
}
