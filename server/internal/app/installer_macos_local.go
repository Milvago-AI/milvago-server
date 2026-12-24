package app

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"
)

// A configured loopback origin is an operator choice, independent of request headers.
func (a *App) localMacOSOrigin(ctx context.Context, tx pgx.Tx) bool {
	if !a.config.LocalMacOSEnrollment || !validOrigin(a.config.AppURL) {
		return false
	}
	u, err := url.Parse(a.config.AppURL)
	if err != nil || u.Scheme != "https" || u.Hostname() != "localhost" {
		return false
	}
	var origin string
	return tx.QueryRow(ctx, `SELECT public_url FROM app_config WHERE singleton AND public_url_confirmed`).Scan(&origin) == nil && origin == a.config.AppURL
}

func (a *App) canIssueLocalMacOSTicket(r *http.Request, tx pgx.Tx, s *Session) bool {
	if s.MFA || !a.localMacOSOrigin(r.Context(), tx) || !isInstanceOwner(r.Context(), tx, s) {
		return false
	}
	var required bool
	return tx.QueryRow(r.Context(), `SELECT settings.require_mfa FROM settings JOIN sessions ON sessions.organization_id=settings.organization_id
		WHERE sessions.organization_id=$1 AND sessions.user_id=$2 AND sessions.token_hash=$3 AND NOT sessions.mfa
		AND sessions.expires_at>clock_timestamp() AND sessions.identity_expires_at>clock_timestamp() FOR SHARE OF settings,sessions`,
		s.OrganizationID, s.UserID, s.TokenHash).Scan(&required) == nil && !required
}

// The reusable deployment secret is never opened or returned by this path.
func (a *App) issueLocalMacOSTicket(ctx context.Context, tx pgx.Tx, s *Session, doc macOSSourceDocument, origin string) (InstallerProvision, error) {
	var provision InstallerProvision
	var parent string
	err := tx.QueryRow(ctx, `SELECT id FROM installer_profiles WHERE organization_id=$1 AND platform IS NULL AND edition=$2 AND NOT revoked AND expires_at>clock_timestamp() FOR UPDATE`, s.OrganizationID, Edition).Scan(&parent)
	if err == pgx.ErrNoRows {
		return provision, apiError{409, "deployment_key_missing", "This organization has no active deployment key."}
	}
	if err != nil {
		return provision, err
	}
	// Concurrent issuers serialize on the parent. Used tickets retain their installation history.
	if _, err = tx.Exec(ctx, `DELETE FROM installer_profiles WHERE id IN (SELECT id FROM installer_profiles WHERE organization_id=$1 AND platform='macos' AND uses=0 AND expires_at<=clock_timestamp() FOR UPDATE SKIP LOCKED)`, s.OrganizationID); err != nil {
		return provision, err
	}
	var pending int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM installer_profiles WHERE organization_id=$1 AND platform='macos' AND NOT revoked AND uses=0 AND expires_at>clock_timestamp()`, s.OrganizationID).Scan(&pending); err != nil {
		return provision, err
	}
	if pending >= 8 {
		return provision, apiError{429, "installer_busy", msgInstallerBusy}
	}
	provision.BootstrapToken = randomToken()
	err = tx.QueryRow(ctx, `INSERT INTO installer_profiles(organization_id,secret_hash,secret_ciphertext,edition,platform,version,expires_at,max_uses,configuration)
		VALUES($1,$2,'',$3,'macos',$4,least(clock_timestamp()+interval '10 minutes',$5),1,jsonb_build_object('deployment_key',$6::text)) RETURNING id,expires_at`,
		s.OrganizationID, hash(provision.BootstrapToken), Edition, doc.Version, doc.ExpiresAt, parent).Scan(&provision.ProfileID, &provision.ExpiresAt)
	if err != nil {
		return provision, err
	}
	provision.Platform, provision.Edition, provision.Version, provision.ServerURL = "macos", Edition, doc.Version, origin
	provision.PolicyPublicKey = base64.StdEncoding.EncodeToString(a.policyKey(s.OrganizationID).Public().(ed25519.PublicKey))
	provision.UpdatePublicKey = base64.StdEncoding.EncodeToString(a.config.UpdatePublicKey)
	if time.Until(provision.ExpiresAt) <= 0 {
		return provision, macOSSourceUnavailable()
	}
	return provision, audit(ctx, tx, s.OrganizationID, s.UserID, "installer.local_macos_ticket", provision.ProfileID)
}
