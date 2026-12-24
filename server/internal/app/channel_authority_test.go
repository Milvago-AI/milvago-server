package app

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

func TestHybridAuthorityProfile(t *testing.T) {
	root, signer, rootKey := testHybridCert(t, nil, nil, "root")
	leaf, leafKey, leafDER := testHybridCert(t, root, signer, "server")
	spec := channelSettings{Root: root.Raw, EnrollmentURL: "https://127.0.0.1:1", OperationalURL: "https://127.0.0.1:2"}
	if err := validateOrigins(spec, leaf); err != nil {
		t.Fatal(err)
	}
	if _, _, err := channelPair(root.Raw, rootKey, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := channelPair(leaf.Raw, leafDER, false); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*x509.Certificate, *x509.Certificate)
	}{
		{"absent-ca-usage", func(c, _ *x509.Certificate) { c.KeyUsage = 0 }},
		{"different-issuer", func(_, parent *x509.Certificate) {
			parent.RawSubject = nil
			parent.Subject = pkix.Name{CommonName: "other"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, parent := *root, *root
			tc.mutate(&cert, &parent)
			der, err := x509.CreateCertificate(rand.Reader, &cert, &parent, signer.Public(), signer)
			if err != nil {
				t.Fatal(err)
			}
			invalid := spec
			invalid.Root = der
			if validateOrigins(invalid, leaf) == nil {
				t.Error("accepted incompatible server authority")
			}
			if _, _, err := channelPair(der, rootKey, true); err == nil {
				t.Error("accepted incompatible device authority")
			}
		})
	}
	t.Run("unknown-additional-purpose", func(t *testing.T) {
		cert := *leaf
		cert.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4, 5}}
		der, err := x509.CreateCertificate(rand.Reader, &cert, root, leafKey.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := channelPair(der, leafDER, false); err == nil {
			t.Error("accepted extra server purpose")
		}
	})
}
