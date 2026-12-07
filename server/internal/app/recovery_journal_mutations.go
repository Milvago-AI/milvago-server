package app

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"
)

// Private until startup replay, identity reconciliation and the serving gate are
// wired together. A non-nil but invalid authority must never use the legacy path.
type recoveryJournalMutationAuthority struct {
	creator *recoveryJournalIntentCreator
	client  *recoveryJournalClient
}

func recoveryJournalAPIKeyRevocationID(org, key string) string {
	digest := sha256.Sum256([]byte("milvago/recovery/api-key-revocation/v1\x00" + org + "\x00" + key))
	return hex.EncodeToString(digest[:16])
}

func recoveryJournalDeviceRevocationID(org, device string) string {
	digest := sha256.Sum256([]byte("milvago/recovery/device-revocation/v1\x00" + org + "\x00" + device))
	return hex.EncodeToString(digest[:16])
}

func recoveryJournalSubjectErasureID(org, subject string) string {
	digest := sha256.Sum256([]byte("milvago/recovery/subject-erasure/v1\x00" + org + "\x00" + subject))
	return hex.EncodeToString(digest[:16])
}

func (a *App) revokeDeviceWithRecoveryJournal(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session, id string) error {
	authority := a.recoveryJournal
	if authority == nil || !authority.creator.valid() || authority.client == nil || authority.client.instance != authority.creator.instance {
		return apiError{503, "recovery_journal_unavailable", "Revocation could not be confirmed. Retry shortly."}
	}
	var canonicalID, status string
	err := tx.QueryRow(r.Context(), `SELECT id::text,status FROM public.devices WHERE organization_id=$1 AND id=$2 FOR UPDATE`, s.OrganizationID, id).Scan(&canonicalID, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return apiError{409, "device_state_conflict", "Device is missing, already in this state, or permanently revoked."}
	}
	if err != nil {
		return err
	}
	if status != "revoked" {
		if _, err := tx.Exec(r.Context(), `UPDATE public.devices SET status='revoked' WHERE organization_id=$1 AND id=$2`, s.OrganizationID, canonicalID); err != nil {
			return err
		}
		if err := audit(r.Context(), tx, s.OrganizationID, s.UserID, "device.revoked", canonicalID); err != nil {
			return err
		}
	}
	fact := recoveryJournalFact{Version: 1, Organization: s.OrganizationID, TargetType: "device", Target: canonicalID}
	accepted, err := commitAuthorizedRecoveryIntent(r.Context(), tx, authority.creator, authority.client, s.OrganizationID, recoveryJournalDeviceRevocationID(s.OrganizationID, canonicalID), "revoke_identity", fact)
	if err != nil || accepted.Record.Sequence == 0 {
		w.Header().Set("Retry-After", "2")
		return apiError{503, "recovery_journal_unavailable", "Revocation could not be confirmed. Retry shortly."}
	}
	reply(w, http.StatusOK, map[string]string{"id": canonicalID, "status": "revoked"})
	return nil
}

func (a *App) revokeAPIKeyWithRecoveryJournal(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session, id string) error {
	authority := a.recoveryJournal
	if authority == nil || !authority.creator.valid() || authority.client == nil || authority.client.instance != authority.creator.instance {
		return apiError{503, "recovery_journal_unavailable", "Revocation could not be confirmed. Retry shortly."}
	}
	var canonicalID string
	var live bool
	// The owner predicate is retained even for retries of an already revoked key.
	// The lock serializes concurrent requests with authentication and revocation.
	err := tx.QueryRow(r.Context(), `SELECT id::text,revoked_at IS NULL FROM public.api_keys
 WHERE organization_id=$1 AND id=$2 AND user_id=$3 FOR UPDATE`, s.OrganizationID, id, s.UserID).Scan(&canonicalID, &live)
	if errors.Is(err, pgx.ErrNoRows) {
		return apiError{404, "not_found", "API key not found."}
	}
	if err != nil {
		return err
	}
	if live {
		if _, err := tx.Exec(r.Context(), `UPDATE public.api_keys SET revoked_at=clock_timestamp() WHERE organization_id=$1 AND id=$2 AND user_id=$3`, s.OrganizationID, canonicalID, s.UserID); err != nil {
			return err
		}
		if err := audit(r.Context(), tx, s.OrganizationID, s.UserID, "api_key.revoke", canonicalID); err != nil {
			return err
		}
	}
	fact := recoveryJournalFact{Version: 1, Organization: s.OrganizationID, TargetType: "api_key", Target: canonicalID}
	id = recoveryJournalAPIKeyRevocationID(s.OrganizationID, canonicalID)
	accepted, err := commitAuthorizedRecoveryIntent(r.Context(), tx, authority.creator, authority.client, s.OrganizationID, id, "revoke_identity", fact)
	if err != nil || accepted.Record.Sequence == 0 {
		// The restrictive local change may already be committed. The immutable
		// intent lets the sender or the same authorized HTTP retry finish delivery.
		w.Header().Set("Retry-After", "2")
		return apiError{503, "recovery_journal_unavailable", "Revocation could not be confirmed. Retry shortly."}
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
	return nil
}
