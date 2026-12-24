// Package agentchannel owns the dedicated TLS profile, independent of console TLS.
package agentchannel

import (
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"sync/atomic"
	"time"
)

var errProfile = errors.New("agent channel requires hybrid-v1")

func ml87(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	pub, ok := cert.PublicKey.(*mldsa.PublicKey)
	return ok && pub.Parameters() == mldsa.MLDSA87()
}

func server(cert tls.Certificate) (*tls.Config, error) {
	if len(cert.Certificate) == 0 {
		return nil, errProfile
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || !ml87(leaf) || leaf.IsCA {
		return nil, errProfile
	}
	cert.Leaf = leaf
	cert.SupportedSignatureAlgorithms = []tls.SignatureScheme{tls.MLDSA87}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		SessionTicketsDisabled: true,
		Certificates:           []tls.Certificate{cert},
		VerifyConnection:       verifyTransport,
	}, nil
}

func verifyTransport(cs tls.ConnectionState) error {
	// Go chooses TLS 1.3 suites internally. Reject a mismatch before HTTP.
	if cs.DidResume || cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 ||
		cs.CipherSuite != tls.TLS_AES_256_GCM_SHA384 {
		return errProfile
	}
	return nil
}

// EnrollmentVerified also protects the HTTP boundary if a handler is
// accidentally attached to another TLS listener.
func EnrollmentVerified(cs *tls.ConnectionState) bool {
	return cs != nil && cs.HandshakeComplete && verifyTransport(*cs) == nil
}

// Enrollment must only serve installation requests, never operational handlers.
func Enrollment(cert tls.Certificate) (*tls.Config, error) {
	return server(cert)
}

// Pin identifies an enrolled certificate and its direct issuing organization.
// The registry must match both values on every request, including keep-alives.
type Pin struct {
	Issuer [48]byte
	Leaf   [48]byte
}

func Device(cs tls.ConnectionState, now time.Time) (Pin, error) {
	if verifyTransport(cs) != nil || len(cs.VerifiedChains) != 1 || len(cs.VerifiedChains[0]) != 2 {
		return Pin{}, errProfile
	}
	chain := cs.VerifiedChains[0]
	leaf, authority := chain[0], chain[1]
	if !ml87(leaf) || !ml87(authority) || leaf.IsCA || !authority.IsCA ||
		len(leaf.ExtKeyUsage) != 1 || len(leaf.UnknownExtKeyUsage) != 0 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		leaf.NotAfter.Sub(leaf.NotBefore) > 90*24*time.Hour {
		return Pin{}, errProfile
	}
	for _, c := range chain {
		if now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
			return Pin{}, errProfile
		}
	}
	return Pin{sha512.Sum384(authority.Raw), sha512.Sum384(leaf.Raw)}, nil
}

// Issuer binds a public trust anchor to exactly one organization. A zero
// retirement time denotes the current issuer. No signing key is needed here.
type Issuer struct {
	Certificate  *x509.Certificate
	Organization string
	RetireAt     time.Time
}

// Shared by the handshake, HTTP and queued publication verifiers. Once a
// cutoff is observed, a backward clock adjustment must not restore trust.
type issuerBinding struct {
	organization string
	retireAt     time.Time
	retired      atomic.Bool
}

// Keep organization names out of CertificateRequest. The same closed set
// of trust roots is checked at the handshake and on each HTTP request.
type Verifier struct {
	roots   *x509.CertPool
	issuers map[[48]byte]*issuerBinding
}

func (v Verifier) issuer(pin Pin, now time.Time) (*issuerBinding, bool) {
	issuer, ok := v.issuers[pin.Issuer]
	if !ok {
		return nil, false
	}
	if !issuer.retireAt.IsZero() && !now.Before(issuer.retireAt) {
		issuer.retired.Store(true)
	}
	return issuer, !issuer.retired.Load()
}

// AuthorizedFor checks the independently resolved tenant, including cached
// device routing, activation and reinstallation after deletion.
func (v Verifier) AuthorizedFor(pin Pin, organization string, now time.Time) bool {
	issuer, ok := v.issuer(pin, now)
	return ok && issuer.organization == organization
}

func (v Verifier) Verify(cs tls.ConnectionState, now time.Time) (Pin, error) {
	if v.roots == nil || verifyTransport(cs) != nil || len(cs.PeerCertificates) != 1 || !ml87(cs.PeerCertificates[0]) {
		return Pin{}, errProfile
	}
	chains, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: v.roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return Pin{}, err
	}
	cs.VerifiedChains = chains
	pin, err := Device(cs, now)
	if err != nil {
		return Pin{}, err
	}
	if _, ok := v.issuer(pin, now); !ok {
		return Pin{}, errProfile
	}
	return pin, nil
}

func Operational(cert tls.Certificate, authorities []Issuer) (*tls.Config, Verifier, error) {
	cfg, err := server(cert)
	if err != nil || len(authorities) == 0 {
		return nil, Verifier{}, errProfile
	}
	roots := x509.NewCertPool()
	issuers := make(map[[48]byte]*issuerBinding, len(authorities))
	keys := make(map[[48]byte]bool, len(authorities))
	for _, issuer := range authorities {
		authority := issuer.Certificate
		if issuer.Organization == "" || !ml87(authority) || !authority.IsCA || authority.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, Verifier{}, errProfile
		}
		// A reissued certificate for the same key is not a new authority.
		key := sha512.Sum384(authority.RawSubjectPublicKeyInfo)
		if keys[key] {
			return nil, Verifier{}, errProfile
		}
		keys[key] = true
		if !issuer.RetireAt.IsZero() && !time.Now().Before(issuer.RetireAt) {
			continue
		}
		issuers[sha512.Sum384(authority.Raw)] = &issuerBinding{organization: issuer.Organization, retireAt: issuer.RetireAt}
		roots.AddCert(authority)
	}
	if len(issuers) == 0 {
		return nil, Verifier{}, errProfile
	}
	verifier := Verifier{roots: roots, issuers: issuers}
	cfg.ClientAuth = tls.RequireAnyClientCert
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		_, err := verifier.Verify(cs, time.Now())
		return err
	}
	return cfg, verifier, nil
}
