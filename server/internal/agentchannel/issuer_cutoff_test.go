package agentchannel

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"
)

func TestIssuerCutoffCannotReopen(t *testing.T) {
	root, key := issue(t, nil, nil, 0)
	server, priv := issue(t, root, key, x509.ExtKeyUsageServerAuth)
	active, _ := issue(t, nil, nil, 0)
	old, oldKey := issue(t, nil, nil, 0)
	leaf, _ := issue(t, old, oldKey, x509.ExtKeyUsageClientAuth)
	deadline := time.Now().Add(time.Minute)
	certificate := tls.Certificate{Certificate: [][]byte{server.Raw}, PrivateKey: priv}
	issuers := []Issuer{{Certificate: active, Organization: "test"}, {Certificate: old, Organization: "test", RetireAt: deadline}}
	cfg, verifier, err := Operational(certificate, issuers)
	if err != nil {
		t.Fatal(err)
	}
	cs := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, CipherSuite: tls.TLS_AES_256_GCM_SHA384, PeerCertificates: []*x509.Certificate{leaf}}
	pin, err := verifier.Verify(cs, deadline.Add(-time.Second))
	if err != nil || !verifier.AuthorizedFor(pin, "test", time.Now()) || verifier.AuthorizedFor(pin, "other", time.Now()) {
		t.Fatal("wrong organization during overlap")
	}
	if _, err := verifier.Verify(cs, deadline); err == nil {
		t.Fatal("issuer valid at cutoff")
	}
	if verifier.AuthorizedFor(pin, "test", time.Now()) || cfg.VerifyConnection(cs) == nil {
		t.Fatal("clock rollback reopened retired issuer")
	}
	if _, _, err := Operational(certificate, append(issuers, Issuer{Certificate: old, Organization: "other"})); err == nil {
		t.Fatal("one issuer accepted for multiple organizations")
	}
}
