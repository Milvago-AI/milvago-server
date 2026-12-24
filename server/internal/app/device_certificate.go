package app

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"milvago/server/internal/agentchannel"
)

const deviceCertificateLifetime = 30 * 24 * time.Hour

type enrollmentTransport struct{}
type deviceAuthority struct {
	cert *x509.Certificate
	key  *mldsa.PrivateKey
}

// The CSR proves possession only. No subject, SAN, requested extension or
// organization supplied by the device is copied into the certificate.
func (ca deviceAuthority) issue(id string, csr []byte, now time.Time) ([]byte, agentchannel.Pin, error) {
	var zero agentchannel.Pin
	if len(csr) > 16384 || !uuidPattern.MatchString(id) || ca.cert == nil || ca.key == nil || !ca.cert.IsCA || now.Before(ca.cert.NotBefore) || !now.Add(deviceCertificateLifetime).Before(ca.cert.NotAfter) {
		return nil, zero, errV5
	}
	req, err := x509.ParseCertificateRequest(csr)
	if err != nil || req.SignatureAlgorithm != x509.MLDSA87 || req.CheckSignature() != nil {
		return nil, zero, errV5
	}
	key, ok := req.PublicKey.(*mldsa.PublicKey)
	if !ok || key.Parameters() != mldsa.MLDSA87() || key.Equal(ca.cert.PublicKey) {
		return nil, zero, errV5
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if err != nil || serial.Sign() == 0 {
		return nil, zero, errV5
	}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: id},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(deviceCertificateLifetime), KeyUsage: x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key, ca.key)
	if err != nil {
		return nil, zero, err
	}
	return raw, agentchannel.Pin{Issuer: sha512.Sum384(ca.cert.Raw), Leaf: sha512.Sum384(raw)}, nil
}

func (a *App) requestCertificate(w http.ResponseWriter, r *http.Request) {
	_, upgrade := r.Context().Value(enrollmentTransport{}).(bool)
	_, renew := requestDeviceDigest(r)
	if upgrade == renew || a.config.channel == nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	a.deviceFirst(func(w http.ResponseWriter, r *http.Request) {
		if err := a.stageCertificate(w, r); err != nil {
			a.fail(w, err)
		}
	})(w, r)
}

func (a *App) stageCertificate(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		CSR []byte `json:"csr"`
	}
	if err := decode(w, r, &body); err != nil {
		return err
	}
	d, err := a.identifyDevice(r)
	if err != nil {
		return err
	}
	issuer, ok := a.config.channel.authorities[d.org]
	if !ok {
		return errPolicyPending
	}
	cert, pin, err := issuer.issue(d.id, body.CSR, time.Now())
	if err != nil {
		return bad("Invalid certificate request.")
	}
	tx, org, id, err := a.deviceTx(r)
	if err != nil {
		return err
	}
	defer tx.Rollback(r.Context())
	// Retain the old binding until the device has durably saved the key and
	// completed a new mTLS handshake. Any concurrent reassociation invalidates it.
	tag, err := tx.Exec(r.Context(), `UPDATE devices SET pending_cert_hash=$3,pending_cert_until=clock_timestamp()+interval '10 minutes',pending_credential_hash=credential_hash WHERE organization_id=$1 AND id=$2`, org, id, devicePinDigest(pin))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errV5
	}
	if err = audit(r.Context(), tx, org, "device:"+id, "device.certificate.stage", id); err != nil {
		return err
	}
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, 201, map[string]any{"device_id": id, "organization_id": org, "certificate": cert})
	return nil
}

func (a *App) activateCertificate(w http.ResponseWriter, r *http.Request) {
	digest, ok := requestDeviceDigest(r)
	if !ok || a.config.channel == nil {
		w.WriteHeader(401)
		return
	}
	if err := a.activateBinding(r, w, digest); err != nil {
		a.fail(w, err)
	}
}

func (a *App) activateBinding(r *http.Request, w http.ResponseWriter, digest []byte) error {
	var body struct {
		Org string `json:"organization_id"`
		ID  string `json:"device_id"`
	}
	denied := apiError{401, "device_unauthorized", msgDeviceCredentialRequired}
	if err := a.checkPublicRequest(r, "activate-certificate", 300, 6000); err != nil {
		return err
	}
	if err := decode(w, r, &body); err != nil {
		return err
	}
	pin, authenticated := r.Context().Value(verifiedDevicePin{}).(agentchannel.Pin)
	if !authenticated || !a.config.channel.verifier.AuthorizedFor(pin, body.Org, time.Now()) || !uuidPattern.MatchString(body.ID) {
		return denied
	}
	tx, err := tenantTx(r.Context(), a.db, body.Org)
	if err != nil {
		return err
	}
	defer tx.Rollback(r.Context())
	var current []byte
	err = tx.QueryRow(r.Context(), `SELECT credential_hash FROM devices WHERE organization_id=$1 AND id=$2 AND status='approved' FOR UPDATE`, body.Org, body.ID).Scan(&current)
	if err == pgx.ErrNoRows {
		return denied
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(current, digest) {
		tag, err := tx.Exec(r.Context(), `UPDATE devices SET credential_hash=$3,active_cert_sha384=$4,pending_cert_hash=NULL,pending_cert_until=NULL,pending_credential_hash=NULL
  WHERE organization_id=$1 AND id=$2 AND pending_cert_hash=$3 AND pending_credential_hash=credential_hash AND pending_cert_until>clock_timestamp()`, body.Org, body.ID, digest, pin.Leaf[:])
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return denied
		}
		// A repair must never return the retired bearer from the installation record.
		if _, err = tx.Exec(r.Context(), `UPDATE installer_installations SET credential_ciphertext='' WHERE organization_id=$1 AND device_id=$2 AND credential_ciphertext<>''`, body.Org, body.ID); err != nil {
			return err
		}
		if err = audit(r.Context(), tx, body.Org, "device:"+body.ID, "device.certificate.activate", body.ID); err != nil {
			return err
		}
	}
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	if !bytes.Equal(current, digest) {
		a.crypto.certActivated.Add(1)
	}
	a.deviceRouting.forget(current)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// Only the dedicated server-authenticated TLS listener can exchange an
// approved credential for a pending device certificate.
func enrollmentHandler(base http.Handler) http.Handler {
	mux := http.NewServeMux()
	for _, pattern := range []string{"POST /v1/enroll", "POST /v2/install", "POST /v2/install/reinstallation", "POST /v2/enroll", "GET /v5/profile", "POST /v5/certificates"} {
		mux.Handle(pattern, base)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !agentchannel.EnrollmentVerified(r.TLS) || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Authorization")) > 1 {
			w.WriteHeader(401)
			return
		}
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), enrollmentTransport{}, true)))
	})
}

func (a *App) registerChannelRoutes() {
	if a.config.signedPolicies != nil {
		a.mux.HandleFunc("POST /v5/install/reinstallation", func(w http.ResponseWriter, r *http.Request) {
			if err := a.confirmReinstallation(w, r); err != nil {
				a.fail(w, err)
			}
		})
		a.mux.HandleFunc("GET /v5/profile", a.channelProfile)
		a.mux.HandleFunc("GET /v5/policy", a.v5Policy)
		a.mux.HandleFunc("POST /v5/certificates", a.requestCertificate)
		a.mux.HandleFunc("POST /v5/certificates/activate", a.activateCertificate)
	}
}

// Recovery requires a fresh session and a CSR carried independently by an
// administrator. The device never sends the private key to the console. The
// previous certificate is disabled immediately, even before activation.
func (a *App) recoverCertificate(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	// Recovery invalidates the previous certificate and approves its replacement.
	if !hasPermission(s.Permissions, "devices.revoke") {
		return forbidden()
	}
	var body struct {
		Org      string `json:"organization_id"`
		ID       string `json:"device_id"`
		Previous []byte `json:"previous_sha384"`
		CSR      []byte `json:"csr"`
		Reason   string `json:"reason"`
	}
	if err := a.requireFreshMFA(r, tx, s); err != nil {
		return err
	}
	if err := decode(w, r, &body); err != nil {
		return err
	}
	org, id := s.OrganizationID, r.PathValue("id")
	body.Reason = strings.TrimSpace(body.Reason)
	if body.Org != org || body.ID != id || !uuidPattern.MatchString(id) || len(body.Previous) != 48 || len(body.CSR) == 0 || len(body.CSR) > 16384 || utf8.RuneCountInString(body.Reason) < 8 || len(body.Reason) > 1000 || strings.ContainsRune(body.Reason, 0) {
		return bad("Invalid certificate recovery request.")
	}
	if a.config.channel == nil {
		return errPolicyPending
	}
	issuer, ok := a.config.channel.authorities[org]
	if !ok {
		return errPolicyPending
	}
	cert, pin, err := issuer.issue(id, body.CSR, time.Now())
	if err != nil {
		return bad("Invalid certificate request.")
	}
	var current []byte
	ctx := r.Context()
	err = tx.QueryRow(ctx, `SELECT credential_hash FROM devices WHERE organization_id=$1 AND id=$2 AND status='approved' AND active_cert_sha384=$3 FOR UPDATE`, org, id, body.Previous).Scan(&current)
	if err == pgx.ErrNoRows {
		return apiError{409, "device_state_conflict", "Check the device and its current certificate."}
	}
	if err != nil {
		return err
	}
	// An unissued random digest cannot be used as a bearer. Keep the last
	// certificate fingerprint to allow an audited retry if the response is lost.
	blocked := make([]byte, 32)
	rand.Read(blocked)
	tag, err := tx.Exec(ctx, `UPDATE devices SET credential_hash=$3,pending_credential_hash=$3,pending_cert_hash=$4,pending_cert_until=clock_timestamp()+interval '10 minutes' WHERE organization_id=$1 AND id=$2`, org, id, blocked, devicePinDigest(pin))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errV5
	}
	csrDigest := sha512.Sum384(body.CSR)
	if err = privacyAudit(r, tx, s, "device.certificate.recover", id, map[string]any{"reason": body.Reason, "csr_sha384": csrDigest[:]}); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	a.deviceRouting.forget(current)
	w.Header().Set("Cache-Control", "no-store")
	reply(w, 201, map[string]any{"device_id": id, "organization_id": org, "certificate": cert})
	return nil
}
