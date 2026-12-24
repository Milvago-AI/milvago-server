package app

import (
	"github.com/jackc/pgx/v5"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

type vaultStatus struct {
	Enabled      bool      `json:"enabled"`
	Organization string    `json:"organization_id"`
	Version      uint32    `json:"version"`
	Migrated     int64     `json:"migrated"`
	Complete     bool      `json:"complete"`
	Stalled      bool      `json:"stalled"`
	Updated      time.Time `json:"updated_at"`
}

func (a *App) getVault(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	status := vaultStatus{Enabled: len(a.config.vaultRoot) == 32, Organization: s.OrganizationID}
	if status.Enabled {
		err := tx.QueryRow(r.Context(), `SELECT version,migrated,completed_at IS NOT NULL,completed_at IS NULL AND updated_at < clock_timestamp()-interval '10 minutes',updated_at
 FROM content_vault_progress p JOIN organizations o ON p.organization_id=o.id AND p.version=o.content_key_version WHERE p.organization_id=$1`, s.OrganizationID).Scan(&status.Version, &status.Migrated, &status.Complete, &status.Stalled, &status.Updated)
		if err != nil {
			return err
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, 200, status)
	return nil
}

func (a *App) rotateVault(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	var b struct {
		Organization string `json:"organization_id"`
		Version      uint32 `json:"version"`
		Reason       string `json:"reason"`
	}
	if err := decode(w, r, &b); err != nil {
		return err
	}
	if err := a.requireFreshMFA(r, tx, s); err != nil {
		return err
	}
	b.Reason = strings.TrimSpace(b.Reason)
	if utf8.RuneCountInString(b.Reason) < 8 || len(b.Reason) > 1000 || strings.ContainsRune(b.Reason, 0) {
		return bad(msgReasonLengthRequired)
	}
	org := s.OrganizationID
	stale := apiError{409, "revision_conflict", "Reload the content key status before rotating."}
	if len(a.config.vaultRoot) != 32 || b.Organization != org || b.Version == 0 {
		return stale
	}
	// Serialize with writers before inspecting progress. A repeated request must
	// never reset an unfinished migration, even if a session switched tenants.
	ctx := r.Context()
	if err := lockContentRotation(ctx, tx, org); err != nil {
		return err
	}
	var ready bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM content_vault_progress WHERE organization_id=$1 AND version=$2 AND completed_at IS NOT NULL)`, org, b.Version).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return stale
	}
	if err := rotateContentKey(ctx, tx, a.config.vaultRoot, org, b.Version); err != nil {
		return err
	}
	if err := privacyAudit(r, tx, s, "privacy.content_key.rotated", org, map[string]any{"reason": b.Reason, "previous_version": b.Version, "version": b.Version + 1}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	reply(w, 200, map[string]any{"version": b.Version + 1})
	return nil
}
