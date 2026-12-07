package backup

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"time"
)

func strongMaterialPublicKey(key any) bool {
	switch key := key.(type) {
	case *rsa.PublicKey:
		return key.N.BitLen() >= 2048 && key.N.BitLen() <= 8192 && key.E == 65537
	case *ecdsa.PublicKey:
		name := key.Curve.Params().Name
		return name == "P-256" || name == "P-384" || name == "P-521"
	case ed25519.PublicKey:
		return len(key) == ed25519.PublicKeySize
	default:
		return false
	}
}

func materialCertificates(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for len(bytes.TrimSpace(data)) != 0 {
		if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, ErrMaterial
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(certs) >= 8 {
			return nil, ErrMaterial
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !strongMaterialPublicKey(certificate.PublicKey) {
			return nil, ErrMaterial
		}
		certs = append(certs, certificate)
		data = rest
	}
	if len(certs) == 0 {
		return nil, ErrMaterial
	}
	return certs, nil
}

func validateMaterialPair(caPEM, certPEM, keyPEM []byte, now time.Time, purpose x509.ExtKeyUsage) (*x509.Certificate, error) {
	ca, err := materialCertificates(caPEM)
	if err != nil {
		return nil, ErrMaterial
	}
	certs, err := materialCertificates(certPEM)
	if err != nil || certs[0].IsCA {
		return nil, ErrMaterial
	}
	keyBlock, trailing := pem.Decode(keyPEM)
	if keyBlock == nil || len(bytes.TrimSpace(trailing)) != 0 || len(keyBlock.Headers) != 0 {
		return nil, ErrMaterial
	}
	if !bytes.HasPrefix(bytes.TrimSpace(keyPEM), []byte("-----BEGIN "+keyBlock.Type+"-----")) {
		return nil, ErrMaterial
	}
	if keyBlock.Type != "PRIVATE KEY" && keyBlock.Type != "RSA PRIVATE KEY" && keyBlock.Type != "EC PRIVATE KEY" {
		return nil, ErrMaterial
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, ErrMaterial
	}
	if key, ok := pair.PrivateKey.(*rsa.PrivateKey); ok && key.Validate() != nil {
		return nil, ErrMaterial
	}
	roots := x509.NewCertPool()
	for _, certificate := range ca {
		if !certificate.IsCA || !certificate.BasicConstraintsValid || (certificate.KeyUsage != 0 && certificate.KeyUsage&x509.KeyUsageCertSign == 0) {
			return nil, ErrMaterial
		}
		roots.AddCert(certificate)
	}
	intermediates := x509.NewCertPool()
	for _, certificate := range certs[1:] {
		intermediates.AddCert(certificate)
	}
	hasPurpose := false
	for _, usage := range certs[0].ExtKeyUsage {
		if usage == purpose {
			hasPurpose = true
		}
	}
	if !hasPurpose || (certs[0].KeyUsage != 0 && certs[0].KeyUsage&x509.KeyUsageDigitalSignature == 0) {
		return nil, ErrMaterial
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{purpose}}); err != nil {
		return nil, ErrMaterial
	}
	return certs[0], nil
}

func validateMaterialPKI(role MaterialRole, files map[string][]byte, now time.Time) error {
	config := bytes.TrimSpace(bytes.ReplaceAll(files["pgbackrest.conf"], []byte("\r\n"), []byte("\n")))
	if now.IsZero() || !(bytes.HasPrefix(config, []byte("[global]\n")) || bytes.Equal(config, []byte("[global]"))) {
		return ErrMaterial
	}
	for _, character := range config {
		if (character < 32 && character != '\n' && character != '\t') || character > 126 {
			return ErrMaterial
		}
	}
	switch role {
	case ClientMaterial:
		first, err := validateMaterialPair(files["repo1-ca.pem"], files["repo1-client.pem"], files["repo1-client.key"], now, x509.ExtKeyUsageClientAuth)
		if err != nil {
			return ErrMaterial
		}
		second, err := validateMaterialPair(files["repo2-ca.pem"], files["repo2-client.pem"], files["repo2-client.key"], now, x509.ExtKeyUsageClientAuth)
		if err != nil || bytes.Equal(first.RawSubjectPublicKeyInfo, second.RawSubjectPublicKeyInfo) {
			return ErrMaterial
		}
	case RepositoryMaterial:
		server, err := validateMaterialPair(files["ca.pem"], files["server.pem"], files["server.key"], now, x509.ExtKeyUsageServerAuth)
		if err != nil || len(server.DNSNames)+len(server.IPAddresses) == 0 {
			return ErrMaterial
		}
	default:
		return ErrMaterial
	}
	return nil
}
