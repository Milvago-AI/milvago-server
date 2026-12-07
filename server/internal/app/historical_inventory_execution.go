package app

import (
	"context"
	"encoding/json"
	"time"
)

type historicalInventoryManifest struct {
	Version          int       `json:"v"`
	Phase            string    `json:"phase"`
	WebComplete      bool      `json:"web_complete"`
	NativeComplete   bool      `json:"native_complete"`
	ProviderFiltered bool      `json:"provider_filtered"`
	WebPages         int       `json:"web_pages"`
	NativePages      int       `json:"native_pages"`
	Earliest         time.Time `json:"earliest"`
}

// Dispatch is derived from the durable encrypted cursor. The selected stage
// starts its own authorized frame and rechecks the current lease and policy.
func (s *historicalJobStore) inventoryExecutionPhase(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (string, error) {
	if s == nil || ring == nil {
		return "", errHistoricalArtifactEvidence
	}
	tx, err := s.beginAuthorizedFrame(ctx, claimed, role)
	if err != nil {
		return "", err
	}
	defer rollbackReadmodelWork(tx)
	job, now, err := historicalFrameJob(ctx, tx, claimed)
	if err != nil {
		return "", err
	}
	if job.Query.Family != "inventory" {
		return "", errHistoricalArtifactEvidence
	}
	ring.mu.RLock()
	defer ring.mu.RUnlock()
	root := ring.keys[job.Scope.KeyID]
	raw, err := openHistoricalArtifact(now, root, job.Scope, job.Request)
	if err != nil {
		return "", err
	}
	_, q, err := decodeHistoricalRequest(now, job, raw)
	clear(raw)
	if err != nil || !historicalInventoryWebScope(q) {
		return "", errHistoricalArtifactEvidence
	}
	if job.Checkpoint == 0 {
		if job.Pages != 0 || len(job.Cursor) != 0 {
			return "", errHistoricalArtifactEvidence
		}
		return "web-scan", nil
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	raw, err = openHistoricalArtifact(now, root, scope, job.Cursor)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	cutoff, err := historicalEventReadCutoff(ctx, tx, role)
	if err != nil {
		return "", err
	}
	if p, e := decodeHistoricalInventoryNativePublishCursor(raw, job, now, root, q, cutoff); e == nil {
		if p.Phase == "inventory-native-ready" {
			return "finish", nil
		}
		return "native-publish", nil
	}
	if p, e := decodeHistoricalInventoryNativeScanProgress(raw, q); e == nil {
		if p.Source.Done {
			return "native-publish", nil
		}
		return "native-scan", nil
	}
	if p, e := decodeHistoricalInventoryWebPublishCursor(raw, job, now, root, q, cutoff); e == nil {
		if p.Phase == "inventory-web-ready" {
			if len(q.Filters.Providers) > 0 {
				return "finish", nil
			}
			return "native-scan", nil
		}
		return "web-publish", nil
	}
	if p, e := decodeHistoricalInventoryWebScanCursor(raw, q); e == nil {
		if p.Done {
			return "web-publish", nil
		}
		return "web-scan", nil
	}
	return "", errHistoricalArtifactEvidence
}

func (s *historicalJobStore) advanceHistoricalInventory(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) (historicalAuditWork, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	phase, err := s.inventoryExecutionPhase(ctx, claimed, role, ring)
	if err != nil {
		return historicalAuditWork{}, err
	}
	switch phase {
	case "web-scan":
		w, e := s.advanceHistoricalInventoryWebScan(ctx, claimed, role, ring)
		return historicalAuditWork{Scanned: w.Scanned, Matched: w.Groups}, e
	case "web-publish":
		w, e := s.advanceHistoricalInventoryWebPublish(ctx, claimed, role, ring)
		return historicalAuditWork{Scanned: w.Scanned, Matched: w.Published}, e
	case "native-scan":
		w, e := s.advanceHistoricalInventoryNativeScan(ctx, claimed, role, ring)
		return historicalAuditWork{Scanned: w.Scanned, Matched: w.Contributions}, e
	case "native-publish":
		w, e := s.advanceHistoricalInventoryNativePublish(ctx, claimed, role, ring)
		return historicalAuditWork{Scanned: w.Scanned, Matched: w.Published}, e
	case "finish":
		e := s.completeHistoricalInventory(ctx, claimed, role, ring)
		return historicalAuditWork{Complete: e == nil}, e
	default:
		return historicalAuditWork{}, errHistoricalArtifactEvidence
	}
}

func (s *historicalJobStore) completeHistoricalInventory(ctx context.Context, claimed historicalJob, role string, ring *historicalKeyRing) error {
	if s == nil || ring == nil {
		return errHistoricalArtifactEvidence
	}
	tx, err := s.beginAuthorizedFrame(ctx, claimed, role)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	job, now, err := historicalFrameJob(ctx, tx, claimed)
	if err != nil {
		return err
	}
	if job.Query.Family != "inventory" || job.Checkpoint == 0 {
		return errHistoricalArtifactEvidence
	}
	ring.mu.RLock()
	defer ring.mu.RUnlock()
	root := ring.keys[job.Scope.KeyID]
	raw, err := openHistoricalArtifact(now, root, job.Scope, job.Request)
	if err != nil {
		return err
	}
	_, q, err := decodeHistoricalRequest(now, job, raw)
	clear(raw)
	if err != nil || !historicalInventoryWebScope(q) {
		return errHistoricalArtifactEvidence
	}
	cutoff, err := historicalEventReadCutoff(ctx, tx, role)
	if err != nil {
		return err
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	raw, err = openHistoricalArtifact(now, root, scope, job.Cursor)
	if err != nil {
		return err
	}
	defer clear(raw)
	manifest := historicalInventoryManifest{Version: 1, Phase: "inventory-ready", WebComplete: true}
	if len(q.Filters.Providers) > 0 {
		p, e := decodeHistoricalInventoryWebPublishCursor(raw, job, now, root, q, cutoff)
		if e != nil || p.Phase != "inventory-web-ready" {
			return errHistoricalArtifactEvidence
		}
		manifest.ProviderFiltered, manifest.WebPages, manifest.Earliest = true, job.Pages, p.Earliest
	} else {
		p, e := decodeHistoricalInventoryNativePublishCursor(raw, job, now, root, q, cutoff)
		if e != nil || p.Phase != "inventory-native-ready" || !p.WebComplete {
			return errHistoricalArtifactEvidence
		}
		var authorized bool
		if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.effective_access($1,$2) a WHERE 'devices.read'=ANY(a.permissions) AND 'discovery.read'=ANY(a.permissions))`, job.Scope.Actor, job.Scope.Organization).Scan(&authorized); e != nil || !authorized {
			return errHistoricalArtifactEvidence
		}
		manifest.NativeComplete, manifest.WebPages, manifest.NativePages, manifest.Earliest = true, p.BasePages, job.Pages-p.BasePages, p.Earliest
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	defer clear(encoded)
	scope.Purpose, scope.Index = "result", uint32(job.Pages)
	cursor, err := sealHistoricalArtifact(now, root, scope, encoded)
	if err != nil {
		return err
	}
	if err = s.publishBatchTx(ctx, tx, job.Scope, job.Lease, historicalBatch{Checkpoint: job.Checkpoint, Page: uint32(job.Pages), Result: cursor, Complete: true}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
