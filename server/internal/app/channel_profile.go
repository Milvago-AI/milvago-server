package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/url"
	"time"
)

// A migrated device authenticates its new TLS and signature anchors with its
// already pinned organization key before transmitting any credential to them.
func (a *App) channelProfile(w http.ResponseWriter, r *http.Request) {
	tx, org, device, err := a.deviceTx(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer tx.Rollback(r.Context())
	ch := a.config.channel
	keys := a.config.signedPolicies[org]
	if ch == nil || keys == nil || keys.org != org {
		a.fail(w, errPolicyPending)
		return
	}
	slh, err := keys.slh.PublicKey().MarshalBinary()
	if err != nil {
		a.fail(w, err)
		return
	}
	profile := map[string]any{"enrollment": ch.enrollmentURL, "operational": ch.operationalURL, "anchor": ch.anchor,
		"edition": Edition, "organization": org, "keyset": keys.keyset, "durable": keys.durable.Public().(ed25519.PublicKey),
		"online": keys.online.Public().(ed25519.PublicKey), "slh": slh, "ml": keys.ml.PublicKey().Bytes()}
	payload, err := json.Marshal([]any{"milvago/channel/v1", device, time.Now().Unix(), profile})
	if err != nil {
		a.fail(w, err)
		return
	}
	signed := ed25519.Sign(a.policyKey(org), payload)
	if err = tx.Commit(r.Context()); err != nil {
		a.fail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, 200, map[string][]byte{"payload": payload, "signature": signed})
}

// Match the agent's self-signed authority and explicit signing usage requirements.
func channelAuthority(root *x509.Certificate) bool {
	return root.IsCA && root.KeyUsage&x509.KeyUsageCertSign != 0 &&
		bytes.Equal(root.RawSubject, root.RawIssuer) && root.CheckSignatureFrom(root) == nil
}

func validateOrigins(s channelSettings, leaf *x509.Certificate) error {
	root, err := x509.ParseCertificate(s.Root)
	if err != nil || !channelAuthority(root) || s.EnrollmentURL == s.OperationalURL {
		return errChannelConfig
	}
	pub, ok := root.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA87() || pub.Equal(leaf.PublicKey) {
		return errChannelConfig
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	for _, origin := range []string{s.EnrollmentURL, s.OperationalURL} {
		u, err := url.Parse(origin)
		if err != nil || u.Hostname() == "" || u.User != nil || origin != "https://"+u.Host {
			return errChannelConfig
		}
		if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: u.Hostname()}); err != nil {
			return errChannelConfig
		}
	}
	return nil
}
