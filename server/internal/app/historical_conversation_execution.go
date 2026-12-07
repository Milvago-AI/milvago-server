package app

import (
	"context"
	"fmt"
	"time"
)

// Routing uses the authenticated durable cursor. The selected stage starts a
// separate authorized frame and rechecks the current lease and authority. The
// routing transaction is released first, including on single-connection workers.
func (s *historicalJobStore) conversationExecutionPhase(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (string, error) {
	if s == nil || ring == nil {
		return "", errHistoricalArtifactEvidence
	}
	tx, e := s.beginAuthorizedFrame(ctx, claimed, role)
	if e != nil {
		return "", e
	}
	defer rollbackReadmodelWork(tx)
	job, now, e := historicalFrameJob(ctx, tx, claimed)
	if e != nil {
		return "", e
	}
	if job.Query.Family != "conversations" {
		return "", errHistoricalArtifactEvidence
	}
	ring.mu.RLock()
	defer ring.mu.RUnlock()
	root := ring.keys[job.Scope.KeyID]
	wire, e := openHistoricalArtifact(now, root, job.Scope, job.Request)
	if e != nil {
		return "", e
	}
	_, q, e := decodeHistoricalRequest(now, job, wire)
	clear(wire)
	if e != nil {
		return "", e
	}
	if job.Checkpoint == 0 {
		if job.Pages != 0 || len(job.Cursor) != 0 {
			return "", errHistoricalArtifactEvidence
		}
		return "scan", nil
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	wire, e = openHistoricalArtifact(now, root, scope, job.Cursor)
	if e != nil {
		return "", e
	}
	defer clear(wire)
	if _, e := decodeHistoricalConversationPublishProgress(wire, job, q); e == nil {
		return "publish", nil
	}
	if p, e := decodeHistoricalConversationOutputSortProgress(wire, q); e == nil {
		if p.Kind == "headers" {
			if p.Stage == "done" {
				return "publish", nil
			}
			return "headers-sort", nil
		}
		if p.Stage == "done" {
			return "members", nil
		}
		return "members-sort", nil
	}
	if p, e := decodeHistoricalConversationMemberProgress(wire, q); e == nil {
		if p.Done {
			return "headers-sort", nil
		}
		return "members", nil
	}
	if p, e := decodeHistoricalConversationCanonicalProgress(wire, q); e == nil {
		if p.Done {
			return "members-sort", nil
		}
		return "canonical", nil
	}
	if p, e := decodeHistoricalConversationAliasProgress(wire, q); e == nil {
		if p.Reduce.Done {
			return "canonical", nil
		}
		return "aliases", nil
	}
	if p, e := decodeHistoricalConversationSortProgress(wire, q); e == nil {
		if p.Stage == "done" {
			return "aliases", nil
		}
		return "raw-sort", nil
	}
	if p, e := decodeHistoricalConversationDLPRollupProgress(wire, q); e == nil {
		if p.Done {
			return "raw-sort", nil
		}
		return "dlp-rollup", nil
	}
	if p, e := decodeHistoricalConversationDLPProgress(wire, q); e == nil {
		if p.Source.Done {
			return "dlp-rollup", nil
		}
		return "dlp", nil
	}
	if p, e := decodeHistoricalConversationCountsProgress(wire, q); e == nil {
		if p.Done {
			return "dlp", nil
		}
		return "counts", nil
	}
	if p, e := decodeHistoricalConversationRawGroupProgress(wire, q); e == nil {
		if p.Done {
			return "counts", nil
		}
		return "raw-groups", nil
	}
	if p, e := decodeHistoricalConversationLinkProgress(wire, q); e == nil {
		if p.Done {
			return "raw-groups", nil
		}
		return "links", nil
	}
	if p, e := decodeHistoricalConversationContextProgress(wire, job, q); e == nil {
		if p.Done {
			return "links", nil
		}
		return "context", nil
	}
	if p, e := decodeHistoricalConversationScanCursor(wire, q); e == nil {
		if p.Source.Done {
			return "context", nil
		}
		return "scan", nil
	}
	return "", errHistoricalArtifactEvidence
}

func (s *historicalJobStore) advanceHistoricalConversations(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalAuditWork, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	phase, e := s.conversationExecutionPhase(ctx, claimed, role, ring)
	if e != nil {
		return historicalAuditWork{}, fmt.Errorf("historical conversations route: %w", e)
	}
	var advance func(context.Context, historicalJob, string, *historicalKeyRing) (historicalConversationScanWork, error)
	switch phase {
	case "scan":
		advance = s.advanceHistoricalConversationScan
	case "context":
		advance = s.advanceHistoricalConversationContext
	case "links":
		advance = s.advanceHistoricalConversationLinks
	case "raw-groups":
		advance = s.advanceHistoricalConversationRawGroups
	case "counts":
		advance = s.advanceHistoricalConversationCounts
	case "dlp":
		advance = s.advanceHistoricalConversationDLP
	case "dlp-rollup":
		advance = s.advanceHistoricalConversationDLPRollup
	case "raw-sort":
		advance = s.advanceHistoricalConversationSort
	case "aliases":
		advance = s.advanceHistoricalConversationAliases
	case "canonical":
		advance = s.advanceHistoricalConversationCanonical
	case "members":
		advance = s.advanceHistoricalConversationMembers
	case "members-sort", "headers-sort":
		kind := "members"
		if phase == "headers-sort" {
			kind = "headers"
		}
		w, e := s.advanceHistoricalConversationOutputSort(ctx, claimed, role, ring, kind)
		if e != nil {
			return historicalAuditWork{}, fmt.Errorf("historical conversations %s: %w", phase, e)
		}
		return historicalAuditWork{Scanned: w.Scanned, Matched: w.Stored}, e
	case "publish":
		w, e := s.advanceHistoricalConversationPublish(ctx, claimed, role, ring)
		if e != nil {
			return historicalAuditWork{}, fmt.Errorf("historical conversations %s: %w", phase, e)
		}
		return historicalAuditWork{Scanned: w.Scanned, Matched: w.Published, Complete: w.Complete}, e
	default:
		return historicalAuditWork{}, errHistoricalArtifactEvidence
	}
	w, e := advance(ctx, claimed, role, ring)
	if e != nil {
		return historicalAuditWork{}, fmt.Errorf("historical conversations %s: %w", phase, e)
	}
	return historicalAuditWork{Scanned: w.Scanned, Matched: w.Stored}, e
}
