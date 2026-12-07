package app

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

type historicalConversationPage struct {
	Version int                            `json:"v"`
	Kind    string                         `json:"kind"`
	Items   []historicalConversationCounts `json:"items"`
}

type historicalConversationManifest struct {
	Version          int       `json:"v"`
	Kind             string    `json:"kind"`
	Pages            int       `json:"pages"`
	SourceGroups     uint64    `json:"source_groups"`
	Groups           uint64    `json:"groups"`
	Members          uint64    `json:"members"`
	Counted          uint64    `json:"counted"`
	DLPEvents        uint64    `json:"dlp_events"`
	Earliest         time.Time `json:"earliest"`
	DLPValidUntil    time.Time `json:"dlp_valid_until"`
	IdentityEarliest time.Time `json:"identity_earliest,omitzero"`
	SearchDLPUntil   time.Time `json:"search_dlp_until,omitzero"`
}

func historicalConversationEarliestValid(at time.Time, q historicalQuery, empty bool) bool {
	if empty {
		return at.IsZero()
	}
	return !at.IsZero() && at.Nanosecond()%1000 == 0 && !at.Before(q.From) && at.Before(q.Until)
}

func validateHistoricalConversationManifest(m historicalConversationManifest, q historicalQuery, pages int, now, cutoff time.Time) bool {
	if !historicalConversationSearchUntilValid(m.SearchDLPUntil, q) || !m.SearchDLPUntil.IsZero() && !m.SearchDLPUntil.After(now) || !historicalConversationActorTimeValid(m.IdentityEarliest, q) || !m.IdentityEarliest.IsZero() && m.IdentityEarliest.Before(m.Earliest) {
		return false
	}
	if q.Family != "conversations" || m.Version != 1 || m.Kind != "conversations-ready" || m.Pages < 0 || m.Pages > 65535 || m.Pages+1 != pages || m.Members > 1<<40 || m.SourceGroups > m.Members || m.Groups > m.SourceGroups || m.Counted > m.Members || m.Counted < m.Groups || m.DLPEvents > m.Counted {
		return false
	}
	if (m.Members == 0) != (m.SourceGroups == 0) || (m.Counted == 0) != (m.Groups == 0) || (m.Groups == 0) != (m.Pages == 0) || uint64(m.Pages) > m.Groups || m.Groups > uint64(m.Pages)*64 {
		return false
	}
	if !historicalConversationEarliestValid(m.Earliest, q, m.Members == 0) || !m.Earliest.IsZero() && m.Earliest.Before(cutoff) {
		return false
	}
	if m.DLPEvents == 0 {
		return m.DLPValidUntil.IsZero()
	}
	return m.DLPValidUntil.Year() >= 1970 && m.DLPValidUntil.Year() <= 9999 && m.DLPValidUntil.Nanosecond()%1000 == 0 && m.DLPValidUntil.After(now) && m.DLPValidUntil.After(m.Earliest)
}

func historicalConversationResultJSON(v any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if e := encoder.Encode(v); e != nil {
		return nil, e
	}
	wire := buffer.Bytes()
	wire = wire[:len(wire)-1]
	if len(wire) == 0 || len(wire) > 1024*1024 {
		clear(wire)
		return nil, errHistoricalArtifactEvidence
	}
	return wire, nil
}

func decodeHistoricalConversationValue(wire []byte, v any) error {
	if len(wire) == 0 || len(wire) > 1024*1024 {
		return errHistoricalArtifactEvidence
	}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return errHistoricalArtifactEvidence
	}
	canonical, e := historicalConversationResultJSON(v)
	defer clear(canonical)
	if e != nil || !bytes.Equal(wire, canonical) {
		return errHistoricalArtifactEvidence
	}
	return nil
}

type historicalConversationPublishProgress struct {
	Phase            string                             `json:"phase"`
	Selected         historicalEventCursor              `json:"selected"`
	SourceCheckpoint uint32                             `json:"source_checkpoint"`
	Pass             uint8                              `json:"pass"`
	Total            uint64                             `json:"total"`
	Read             uint64                             `json:"read"`
	Groups           uint64                             `json:"groups"`
	Members          uint64                             `json:"members"`
	Counted          uint64                             `json:"counted"`
	DLPEvents        uint64                             `json:"dlp_events"`
	DataPages        int                                `json:"data_pages"`
	Earliest         time.Time                          `json:"earliest"`
	DLPValidUntil    time.Time                          `json:"dlp_valid_until"`
	Last             *historicalConversationOutputOrder `json:"last,omitempty"`
}

func decodeHistoricalConversationPublishProgress(wire []byte, job historicalJob, q historicalQuery) (historicalConversationPublishProgress, error) {
	var p historicalConversationPublishProgress
	if len(wire) == 0 || len(wire) > 8192 || q.Family != "conversations" {
		return p, errHistoricalArtifactEvidence
	}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || !p.Selected.Done || !historicalEventCursorValid(p.Selected, q) || p.SourceCheckpoint == 0 || p.SourceCheckpoint >= job.Checkpoint || p.Pass > 33 || p.Total > 1<<40 || p.Total > uint64(128)<<p.Pass || p.Read > p.Total || p.Groups > p.Read || p.Members > 1<<40 || p.Members < p.Read || (p.Read == 0) != (p.Members == 0) || p.Counted > p.Members || p.Counted < p.Groups || (p.Counted == 0) != (p.Groups == 0) || p.DLPEvents > p.Counted || p.DataPages != job.Pages || p.DataPages < 0 || p.DataPages > 65535 {
		return historicalConversationPublishProgress{}, errHistoricalArtifactEvidence
	}
	if (p.Phase != "conversation-publish-v1" || p.Read == p.Total) && (p.Phase != "conversation-publish-ready" || p.Read != p.Total) {
		return historicalConversationPublishProgress{}, errHistoricalArtifactEvidence
	}
	if !historicalConversationEarliestValid(p.Earliest, q, p.Total == 0) || (p.Read == 0) != (p.Last == nil) || p.Last != nil && !historicalConversationOutputOrderValid(*p.Last, q, "headers") || (p.DLPEvents == 0) != p.DLPValidUntil.IsZero() || p.DLPEvents > 0 && (p.DLPValidUntil.Year() < 1970 || p.DLPValidUntil.Year() > 9999 || p.DLPValidUntil.Nanosecond()%1000 != 0 || !p.DLPValidUntil.After(p.Earliest)) || uint64(p.DataPages) > p.Groups || p.Groups > uint64(p.DataPages)*64 {
		return historicalConversationPublishProgress{}, errHistoricalArtifactEvidence
	}
	canonical, e := historicalConversationCursorJSON(p)
	defer clear(canonical)
	if e != nil || !bytes.Equal(wire, canonical) {
		return historicalConversationPublishProgress{}, errHistoricalArtifactEvidence
	}
	return p, nil
}

type historicalConversationPublishWork struct {
	Scanned, Published int
	Complete           bool
}

// A result page is never served while its job is running. The final manifest
// is a separate atomic completion frame; no partial set can become complete.
func (s *historicalJobStore) advanceHistoricalConversationPublish(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalConversationPublishWork, error) {
	var empty historicalConversationPublishWork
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
	if job.Query.Family != "conversations" || job.Checkpoint == 0 || job.Checkpoint == ^uint32(0) || job.Pages < 0 || job.Pages > 65535 {
		return empty, errHistoricalArtifactEvidence
	}
	if present, e := lockHistoricalConversationSortRuns(ctx, tx); e != nil || !present {
		if e != nil {
			return empty, e
		}
		return empty, errHistoricalArtifactEvidence
	}
	if e = pinConversationGlobalSourceNowait(ctx, tx, job.Scope.Organization); e != nil {
		return empty, e
	}
	if e = requireHistoricalEventSource(ctx, tx, role); e != nil {
		return empty, e
	}
	cutoff, e := historicalEventReadCutoff(ctx, tx, role)
	if e != nil {
		return empty, e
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
	p, e := decodeHistoricalConversationPublishProgress(wire, job, q)
	if e != nil {
		previous, e := decodeHistoricalConversationOutputSortProgress(wire, q)
		if e != nil || previous.Kind != "headers" || previous.Stage != "done" || previous.Total != previous.Expected || job.Pages != 0 {
			clear(wire)
			return empty, errHistoricalArtifactEvidence
		}
		p = historicalConversationPublishProgress{Phase: "conversation-publish-v1", Selected: previous.Selected, SourceCheckpoint: job.Checkpoint, Pass: previous.Pass, Total: previous.Total, Earliest: previous.Earliest}
		if p.Total == 0 {
			p.Phase = "conversation-publish-ready"
		}
	}
	clear(wire)
	if e = historicalConversationActorEvidenceCurrent(ctx, tx, q, p.Selected.IdentityEarliest, p.Selected.SearchDLPUntil); e != nil {
		return empty, e
	}
	if !p.Earliest.IsZero() && p.Earliest.Before(cutoff) || !p.DLPValidUntil.IsZero() && !p.DLPValidUntil.After(now) {
		return empty, errHistoricalArtifactEvidence
	}
	batch := historicalBatch{Checkpoint: job.Checkpoint, Page: uint32(job.Pages)}
	seal := func(index uint32, value any) ([]byte, error) {
		wire, e := historicalConversationResultJSON(value)
		defer clear(wire)
		if e != nil {
			return nil, e
		}
		scope := job.Scope
		scope.Purpose, scope.Index = "result", index
		return sealHistoricalArtifact(now, root, scope, wire)
	}
	if p.Phase == "conversation-publish-ready" {
		manifest := historicalConversationManifest{Version: 1, Kind: "conversations-ready", Pages: p.DataPages, SourceGroups: p.Total, Groups: p.Groups, Members: p.Members, Counted: p.Counted, DLPEvents: p.DLPEvents, Earliest: p.Earliest, DLPValidUntil: p.DLPValidUntil, IdentityEarliest: p.Selected.IdentityEarliest, SearchDLPUntil: p.Selected.SearchDLPUntil}
		if !validateHistoricalConversationManifest(manifest, q, job.Pages+1, now, cutoff) {
			return empty, errHistoricalArtifactEvidence
		}
		batch.Result, e = seal(uint32(job.Pages), manifest)
		if e != nil {
			return empty, e
		}
		batch.Complete = true
	} else {
		codec, e := newHistoricalConversationOutputCodec(now, root, job.Scope, q, "headers")
		if e != nil {
			return empty, e
		}
		defer codec.clear()
		source := job
		source.Checkpoint = p.SourceCheckpoint
		source.Pages = 0
		rows, _, e := codec.readRun(ctx, tx, source, p.Pass, 0, p.Read, min(uint64(64), p.Total-p.Read))
		if e != nil {
			return empty, e
		}
		if !codec.ordered(rows, p.Last) {
			return empty, errHistoricalArtifactEvidence
		}
		parts := make([]historicalConversationCounts, len(rows))
		items := make([]historicalConversationCounts, 0, len(rows))
		for i, row := range rows {
			v := *row.Header
			parts[i] = v
			if !historicalConversationDLPCountCurrent(v, now) || uint64(v.Members) > 1<<40-p.Members {
				return empty, errHistoricalArtifactEvidence
			}
			p.Members += uint64(v.Members)
			p.Counted += uint64(v.Counted)
			p.DLPEvents += uint64(v.DLPEvents)
			if v.DLPEvents > 0 && (p.DLPValidUntil.IsZero() || v.DLPValidUntil.Before(p.DLPValidUntil)) {
				p.DLPValidUntil = v.DLPValidUntil
			}
			if v.Counted > 0 {
				items = append(items, v)
				p.Groups++
			}
		}
		if e = requireHistoricalConversationMemberProofs(ctx, tx, job, now, root, q, parts); e != nil {
			return empty, e
		}
		removed, e := deleteHistoricalConversationSortRun(ctx, tx, job, p.Pass, 0, p.Read, uint64(len(rows)))
		if e != nil {
			return empty, e
		}
		if e = historicalConversationChargeTx(ctx, tx, job, -removed); e != nil {
			return empty, e
		}
		p.Read += uint64(len(rows))
		if len(rows) > 0 {
			last := rows[len(rows)-1].order("headers")
			p.Last = &last
		}
		if len(items) > 0 {
			if job.Pages >= 65535 {
				return empty, errHistoricalJobQuota
			}
			batch.Result, e = seal(uint32(job.Pages), historicalConversationPage{Version: 1, Kind: "conversation-headers", Items: items})
			if e != nil {
				return empty, e
			}
			p.DataPages++
		}
		if p.Read == p.Total {
			p.Phase = "conversation-publish-ready"
		}
		wire, e = historicalConversationCursorJSON(p)
		if e != nil {
			return empty, e
		}
		defer clear(wire)
		// Validate the post-commit page/checkpoint values before recording progress.
		next := job
		next.Checkpoint++
		next.Pages = p.DataPages
		if _, e = decodeHistoricalConversationPublishProgress(wire, next, q); e != nil {
			return empty, e
		}
		scope.Index = job.Checkpoint + 1
		batch.Cursor, e = sealHistoricalArtifact(now, root, scope, wire)
		if e != nil {
			return empty, e
		}
		empty.Scanned, empty.Published = len(rows), len(items)
	}
	if e = s.publishBatchTx(ctx, tx, job.Scope, job.Lease, batch); e != nil {
		return historicalConversationPublishWork{}, e
	}
	if !batch.Complete {
		tag, e := tx.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=least(expires_at,clock_timestamp()+interval '30 seconds') WHERE organization_id=$1 AND job_id=$2 AND state='running' AND lease_id=$3 AND expires_at>clock_timestamp()`, job.Scope.Organization, job.Scope.Job, job.Lease)
		if e != nil {
			return historicalConversationPublishWork{}, e
		}
		if tag.RowsAffected() != 1 {
			return historicalConversationPublishWork{}, errHistoricalArtifactEvidence
		}
	}
	if e = tx.Commit(ctx); e != nil {
		return historicalConversationPublishWork{}, e
	}
	empty.Complete = batch.Complete
	return empty, nil
}
