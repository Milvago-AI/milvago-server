package app

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"milvago/server/internal/agentchannel"

	"github.com/jackc/pgx/v5"
)

type reinstallationRequest struct {
	DeviceID   string `json:"device_id"`
	Credential string `json:"credential"`
	Nonce      string `json:"nonce"`
}

func (a *App) registerReinstallationRoute() {
	a.mux.HandleFunc("POST /v2/install/reinstallation", func(w http.ResponseWriter, r *http.Request) {
		if err := a.confirmReinstallation(w, r); err != nil {
			a.fail(w, err)
		}
	})
}

// A current organization deployment key authorizes this check, not an expired
// device credential. It does not create devices or override an existing revocation.
// Signed, nonce-bound responses prevent an HTTP error or replay becoming a reset.
func (a *App) confirmReinstallation(w http.ResponseWriter, r *http.Request) error {
	if err := a.checkPublicRequest(r, "reinstallation", 300, 1200); err != nil {
		return err
	}
	var body reinstallationRequest
	var token string
	var expected []byte
	purpose := "milvago/reinstallation/v1"
	pin, mtls := r.Context().Value(verifiedDevicePin{}).(agentchannel.Pin)
	if r.URL.Path == "/v5/install/reinstallation" {
		if !mtls || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || a.config.channel == nil {
			return installerUnavailable()
		}
		var repair struct {
			DeviceID string `json:"device_id"`
			Nonce    string `json:"nonce"`
			Key      string `json:"deployment_key"`
		}
		if err := decode(w, r, &repair); err != nil {
			return err
		}
		if len(repair.Key) != 43 || r.TLS.PeerCertificates[0].Subject.CommonName != repair.DeviceID {
			return installerUnavailable()
		}
		body.DeviceID, body.Nonce, token = repair.DeviceID, repair.Nonce, repair.Key
		expected = devicePinDigest(pin)
		purpose = "milvago/reinstallation/v5"
	} else {
		bearer := r.Header.Get("Authorization")
		if mtls || !strings.HasPrefix(bearer, "Bearer ") || len(bearer) != 50 {
			return installerUnavailable()
		}
		token = strings.TrimPrefix(bearer, "Bearer ")
		if err := decode(w, r, &body); err != nil {
			return err
		}
		credential, err := base64.RawURLEncoding.DecodeString(body.Credential)
		if err != nil || len(credential) != 32 || len(body.Credential) != 43 {
			return bad("Invalid reinstallation identity.")
		}
		expected = hash(body.Credential)
	}
	if !uuidPattern.MatchString(body.DeviceID) || !uuidPattern.MatchString(body.Nonce) {
		return bad("Invalid reinstallation identity.")
	}
	var org string
	err := a.db.QueryRow(r.Context(), `SELECT organization_id FROM installer_identity($1)`, hash(token)).Scan(&org)
	if err == pgx.ErrNoRows {
		return installerUnavailable()
	}
	if err != nil {
		return err
	}
	// A deleted device has no row left to bind it to a tenant. Require the
	// issuing authority even in that case, independently of the deployment key.
	if mtls {
		if !a.config.channel.verifier.AuthorizedFor(pin, org, time.Now()) {
			return installerUnavailable()
		}
	}
	// Spent only once the key is known, so invented keys cannot fill the window.
	if err := a.checkIngestRate(r.Context(), "reinstallation:"+string(hash(token)), 300); err != nil {
		return err
	}
	tx, err := tenantTx(r.Context(), a.db, org)
	if err != nil {
		return err
	}
	defer tx.Rollback(r.Context())
	var keyID string
	err = tx.QueryRow(r.Context(), `SELECT id FROM installer_profiles WHERE organization_id=$1 AND secret_hash=$2 AND platform IS NULL AND NOT revoked AND expires_at>now() AND edition=$3 FOR SHARE`, org, hash(token), Edition).Scan(&keyID)
	if err == pgx.ErrNoRows {
		return installerUnavailable()
	}
	if err != nil {
		return err
	}
	var status string
	var digest []byte
	err = tx.QueryRow(r.Context(), `SELECT status,credential_hash FROM devices WHERE organization_id=$1 AND id=$2 FOR SHARE`, org, body.DeviceID).Scan(&status, &digest)
	if err == pgx.ErrNoRows {
		status = "deleted"
	} else if err != nil {
		return err
	} else {
		if !equal(string(expected), string(digest)) {
			return installerUnavailable()
		}
		switch status {
		case "approved", "pending":
			status = "present"
		case "revoked":
		default:
			return installerUnavailable()
		}
	}
	confirmation := map[string]any{
		"purpose": purpose, "device_id": body.DeviceID,
		"nonce": body.Nonce, "status": status,
	}
	if mtls {
		// Revision identifies the v5 confirmation format. The freshly generated
		// request nonce, not a monotonic policy revision, prevents replay.
		confirmation["revision"] = 5
	}
	payload, err := json.Marshal(confirmation)
	if err != nil {
		return err
	}
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	if mtls {
		return a.sendShortPolicy(w, r, org, body.DeviceID, "reinstallation", 5, payload)
	}
	signature := ed25519.Sign(a.policyKey(org), payload)
	reply(w, 200, map[string]string{"payload": base64.StdEncoding.EncodeToString(payload), "signature": base64.StdEncoding.EncodeToString(signature)})
	return nil
}
