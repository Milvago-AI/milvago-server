package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

func decodeHistoricalInventoryValue(wire []byte, value any) error {
	if len(wire) == 0 || len(wire) > 1048576 {
		return errHistoricalArtifactEvidence
	}
	scanner := json.NewDecoder(bytes.NewReader(wire))
	scanner.UseNumber()
	budget := 16384
	if scanHistoricalJSON(scanner, 0, &budget) != nil {
		return errHistoricalArtifactEvidence
	}
	if _, err := scanner.Token(); err != io.EOF {
		return errHistoricalArtifactEvidence
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil {
		return errHistoricalArtifactEvidence
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(wire, canonical) {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func validateHistoricalInventoryManifest(m historicalInventoryManifest, q historicalQuery, pages int, cutoff time.Time) bool {
	if m.Version != 1 || m.Phase != "inventory-ready" || !m.WebComplete || m.WebPages < 0 || m.NativePages < 0 || m.WebPages > 65535 || m.NativePages > 65535 || m.WebPages+m.NativePages+1 != pages {
		return false
	}
	if m.ProviderFiltered != (len(q.Filters.Providers) > 0) || m.NativeComplete == m.ProviderFiltered || (!m.NativeComplete && m.NativePages != 0) {
		return false
	}
	if m.WebPages+m.NativePages == 0 {
		return m.Earliest.IsZero()
	}
	return !m.Earliest.IsZero() && m.Earliest.Nanosecond()%1000 == 0 && !m.Earliest.Before(q.From) && !m.Earliest.Before(cutoff) && m.Earliest.Before(q.Until)
}

func historicalInventoryResultPage(r *http.Request, tx pgx.Tx, role, id string, page uint32, ring *historicalKeyRing) (json.RawMessage, error) {
	if r == nil || tx == nil || ring == nil {
		return nil, errHistoricalArtifactEvidence
	}
	privacy := privacyFor(r)
	if privacy == nil || privacy.session == nil {
		return nil, errHistoricalArtifactEvidence
	}
	session := privacy.session
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	job, _, q, plain, err := historicalInteractiveArtifacts(r.Context(), tx, role, session, id, page, ring)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	if job.Pages < 1 || page >= uint32(job.Pages-1) {
		return nil, errHistoricalJobUnavailable
	}
	if !historicalInventoryWebScope(q) {
		return nil, errHistoricalArtifactEvidence
	}
	for _, permission := range q.requiredPermissions() {
		if !hasPermission(session.Permissions, permission) {
			return nil, errHistoricalArtifactEvidence
		}
	}
	if err = requireIndividual(r); err != nil {
		return nil, err
	}
	if err = requireHistoricalInventorySourceEntry(r.Context(), tx, role); err != nil {
		return nil, err
	}
	cutoff, err := historicalEventReadCutoff(r.Context(), tx, role)
	if err != nil {
		return nil, err
	}
	manifestWire := plain
	if page != uint32(job.Pages-1) {
		var ciphertext []byte
		var now time.Time
		if err = tx.QueryRow(r.Context(), `SELECT public.historical_job_page($1,$2,$3,$4,$5),clock_timestamp()`, job.Scope.Organization, id, session.TokenHash, job.Pages-1, job.Scope.Authority).Scan(&ciphertext, &now); err != nil {
			return nil, err
		}
		scope := job.Scope
		scope.Purpose, scope.Index = "result", uint32(job.Pages-1)
		manifestWire, err = ring.open(now, scope, ciphertext)
		if err != nil {
			return nil, err
		}
		defer clear(manifestWire)
	}
	var manifest historicalInventoryManifest
	if decodeHistoricalInventoryValue(manifestWire, &manifest) != nil || !validateHistoricalInventoryManifest(manifest, q, job.Pages, cutoff) {
		return nil, errHistoricalArtifactEvidence
	}
	items := make([]map[string]any, 0, 128)
	if page < uint32(manifest.WebPages) {
		var result historicalInventoryWebPage
		if decodeHistoricalInventoryValue(plain, &result) != nil || result.Version != 1 || result.Lane != "web" || len(result.Totals) == 0 || len(result.Totals) > 128 {
			return nil, errHistoricalArtifactEvidence
		}
		for _, t := range result.Totals {
			if !historicalInventoryWebTotalValid(t, q, cutoff) {
				return nil, errHistoricalArtifactEvidence
			}
			items = append(items, map[string]any{"type": "web", "provider": t.Provider, "devices": t.Devices, "visits": t.Visits, "blocked": t.Blocked, "first_at": t.FirstAt, "last_at": t.LastAt})
		}
	} else {
		var result historicalInventoryNativePage
		if decodeHistoricalInventoryValue(plain, &result) != nil || result.Version != 1 || result.Lane != "native" || len(result.Totals) == 0 || len(result.Totals) > 128 {
			return nil, errHistoricalArtifactEvidence
		}
		for _, t := range result.Totals {
			if !historicalInventoryNativeTotalValid(t, q, cutoff) {
				return nil, errHistoricalArtifactEvidence
			}
			states := make([]string, 0, 4)
			for i, name := range []string{"executed", "indication", "installed", "interface_recognized"} {
				if t.States&(1<<i) != 0 {
					states = append(states, name)
				}
			}
			items = append(items, map[string]any{"type": "native", "application": t.Application, "devices": t.Devices, "instances": t.Instances, "states": states, "first_at": t.FirstAt, "last_at": t.LastAt})
		}
	}
	return json.Marshal(items)
}
