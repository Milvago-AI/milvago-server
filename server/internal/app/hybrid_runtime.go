package app

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"milvago/server/internal/agentchannel"
)

var errChannelConfig = errors.New("invalid hybrid channel configuration")

type channelSettings struct {
	Root           []byte           `json:"server_root_der"`
	EnrollmentURL  string           `json:"enrollment_url"`
	OperationalURL string           `json:"operational_url"`
	Enrollment     string           `json:"enrollment_listen"`
	Operational    string           `json:"operational_listen"`
	Certificate    []byte           `json:"server_der"`
	Key            []byte           `json:"server_pkcs8"`
	Tenants        []tenantMaterial `json:"organizations"`
}

// Only public verification material is retained during a planned rotation.
type previousIssuer struct {
	Certificate []byte    `json:"issuer_der"`
	RetireAt    time.Time `json:"retire_at"`
}

type tenantMaterial struct {
	Previous    *previousIssuer `json:"previous_issuer,omitempty"`
	ID          string          `json:"id"`
	Keyset      string          `json:"keyset"`
	Seed        []byte          `json:"policy_seed"`
	Certificate []byte          `json:"issuer_der"`
	Key         []byte          `json:"issuer_pkcs8"`
}
type hybridRuntime struct {
	allowLegacy                   bool
	verifier                      agentchannel.Verifier
	anchor                        []byte
	anchorStart, anchorExpiry     time.Time
	issuerRetirement              time.Time
	enrollmentURL, operationalURL string
	enrollment, operational       string
	setup, live                   *tls.Config
	authorities                   map[string]deviceAuthority
}

func loadChannel(c *Config, path string, session []byte) error {
	if !c.ServesAPI() {
		return nil
	}
	// A declared transport requirement survives an accidentally missing file
	// setting. A configured channel is strict unless migration is explicit.
	mode := os.Getenv("MILVAGO_AGENT_CHANNEL_MODE")
	if mode != "" && mode != "strict" && mode != "migration" {
		return errChannelConfig
	}
	if path == "" {
		if mode != "" {
			return errChannelConfig
		}
		return nil
	}
	if !filepath.IsAbs(path) {
		return errChannelConfig
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 16<<20 {
		return errChannelConfig
	}
	f, err := os.Open(path)
	if err != nil {
		return errChannelConfig
	}
	defer f.Close()
	observed, err := f.Stat()
	if err != nil || !os.SameFile(info, observed) || observed.Mode().Perm()&0077 != 0 {
		return errChannelConfig
	}
	raw, err := io.ReadAll(io.LimitReader(f, (16<<20)+1))
	defer clear(raw)
	if err != nil || int64(len(raw)) != info.Size() {
		return errChannelConfig
	}
	var spec channelSettings
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&spec) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return errChannelConfig
	}
	if err := configureChannel(c, spec, session); err != nil {
		return err
	}
	c.channel.allowLegacy = mode == "migration"
	return nil
}

func channelPair(raw, pkcs8 []byte, ca bool) (*x509.Certificate, *mldsa.PrivateKey, error) {
	cert, err := x509.ParseCertificate(raw)
	now := time.Now()
	if err != nil || cert.IsCA != ca || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || cert.SignatureAlgorithm != x509.MLDSA87 {
		return nil, nil, errChannelConfig
	}
	if ca {
		if !channelAuthority(cert) || !now.Add(deviceCertificateLifetime).Before(cert.NotAfter) {
			return nil, nil, errChannelConfig
		}
	} else if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(cert.ExtKeyUsage) != 1 || len(cert.UnknownExtKeyUsage) != 0 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || len(cert.DNSNames)+len(cert.IPAddresses) == 0 {
		return nil, nil, errChannelConfig
	}
	key, err := x509.ParsePKCS8PrivateKey(pkcs8)
	priv, ok := key.(*mldsa.PrivateKey)
	if err != nil || !ok || priv.PublicKey().Parameters() != mldsa.MLDSA87() || !priv.PublicKey().Equal(cert.PublicKey) {
		return nil, nil, errChannelConfig
	}
	return cert, priv, nil
}

func configureChannel(c *Config, s channelSettings, session []byte) error {
	if s.Enrollment == s.Operational || len(s.Tenants) == 0 {
		return errChannelConfig
	}
	for _, addr := range []string{s.Enrollment, s.Operational} {
		if _, port, err := net.SplitHostPort(addr); err != nil || port == "" || port == "0" {
			return errChannelConfig
		}
	}
	leaf, key, err := channelPair(s.Certificate, s.Key, false)
	if err != nil {
		return err
	}
	if err := validateOrigins(s, leaf); err != nil {
		return err
	}
	serverRoot, err := x509.ParseCertificate(s.Root)
	if err != nil {
		return errChannelConfig
	}
	server := tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
	runtime := &hybridRuntime{anchor: s.Root, anchorStart: serverRoot.NotBefore, anchorExpiry: serverRoot.NotAfter, enrollmentURL: s.EnrollmentURL, operationalURL: s.OperationalURL, enrollment: s.Enrollment, operational: s.Operational, authorities: make(map[string]deviceAuthority)}
	issuers := make(map[string]*policyIssuer)
	var authorities []agentchannel.Issuer
	seen := map[[32]byte]bool{}
	remember := func(seed []byte) bool {
		fingerprint := sha256.Sum256(seed)
		if len(seed) != 32 || [32]byte(seed) == [32]byte{} || seen[fingerprint] {
			return false
		}
		seen[fingerprint] = true
		return true
	}
	// Do not let a journal key double as an online signing key. Keep
	// only fingerprints, and publish them after the entire profile validates.
	rememberOnline := func(seed []byte) bool {
		_, shared := c.historicalForbidden[sha256.Sum256(seed)]
		return !shared && remember(seed)
	}
	// The migration job validates the profile without access to API sessions.
	// Every API replica still checks its session key before opening a listener.
	if (c.ProcessRole() != RoleMigrate && !remember(session)) || !rememberOnline(key.Bytes()) {
		return errChannelConfig
	}
	if len(c.SigningKey) == 64 {
		if !remember(c.SigningKey.Seed()) {
			return errChannelConfig
		}
	}
	if len(c.vaultRoot) == 32 && !remember(c.vaultRoot) {
		return errChannelConfig
	}
	for _, content := range c.ContentKeys {
		if !remember(content) {
			return errChannelConfig
		}
	}
	for _, t := range s.Tenants {
		if !uuidPattern.MatchString(t.ID) || t.ID != strings.ToLower(t.ID) || issuers[t.ID] != nil || !rememberOnline(t.Seed) {
			return errChannelConfig
		}
		root, priv, err := channelPair(t.Certificate, t.Key, true)
		// Do not accept the offline server trust anchor as an online tenant issuer.
		if err != nil || bytes.Equal(root.RawSubjectPublicKeyInfo, serverRoot.RawSubjectPublicKeyInfo) || !rememberOnline(priv.Bytes()) {
			return errChannelConfig
		}
		issuer, err := newPolicyIssuer(t.ID, t.Keyset, t.Seed)
		if err != nil {
			return errChannelConfig
		}
		issuers[t.ID] = issuer
		authorities = append(authorities, agentchannel.Issuer{Certificate: root, Organization: t.ID})
		if prior := t.Previous; prior != nil {
			previous, err := x509.ParseCertificate(prior.Certificate)
			now := time.Now()
			if err != nil || !channelAuthority(previous) || previous.SignatureAlgorithm != x509.MLDSA87 ||
				bytes.Equal(previous.RawSubjectPublicKeyInfo, serverRoot.RawSubjectPublicKeyInfo) ||
				bytes.Equal(previous.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) ||
				now.Before(previous.NotBefore) || !prior.RetireAt.After(previous.NotBefore) ||
				prior.RetireAt.After(previous.NotAfter) || prior.RetireAt.After(now.Add(deviceCertificateLifetime)) {
				return errChannelConfig
			}
			// Retain the deadline for monitoring until the operator removes the old entry.
			if runtime.issuerRetirement.IsZero() || prior.RetireAt.Before(runtime.issuerRetirement) {
				runtime.issuerRetirement = prior.RetireAt
			}
			authorities = append(authorities, agentchannel.Issuer{Certificate: previous, Organization: t.ID, RetireAt: prior.RetireAt})
		}
		runtime.authorities[t.ID] = deviceAuthority{root, priv}
	}
	runtime.setup, err = agentchannel.Enrollment(server)
	if err != nil {
		return err
	}
	runtime.live, runtime.verifier, err = agentchannel.Operational(server, authorities)
	if err != nil {
		return err
	}
	if c.historicalPurposeReady {
		merged := make(map[[32]byte]struct{}, len(c.historicalForbidden)+len(seen))
		for hash := range c.historicalForbidden {
			merged[hash] = struct{}{}
		}
		for hash := range seen {
			merged[hash] = struct{}{}
		}
		c.historicalForbidden = merged
	}
	c.channel = runtime
	c.signedPolicies = issuers
	return nil
}

// A keep-alive request can arrive long after the peer validated our chain.
// Apply the same validity window to new handshakes and to every HTTP request,
// without changing the verifier on the shared TLS configuration.
func (ch *hybridRuntime) guardServerIdentity(cfg *tls.Config, next http.Handler) (*tls.Config, http.Handler) {
	leaf := cfg.Certificates[0].Leaf
	clock := cfg.Time
	if clock == nil {
		clock = time.Now
	}
	valid := func() bool {
		now := clock()
		return !now.Before(ch.anchorStart) && now.Before(ch.anchorExpiry) &&
			!now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
	}
	guarded := cfg.Clone()
	guarded.VerifyConnection = func(cs tls.ConnectionState) error {
		if !valid() {
			return errChannelConfig
		}
		return cfg.VerifyConnection(cs)
	}
	return guarded, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !valid() {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Open all sockets before serving any request. A bind error must not leave
// a partially active migration or redirect an agent to the public API.
func (a *App) AgentListeners(base http.Handler) ([]*http.Server, []net.Listener, error) {
	ch := a.config.channel
	if ch == nil {
		return nil, nil, nil
	}
	var servers []*http.Server
	var listeners []net.Listener
	for _, profile := range []struct {
		addr    string
		cfg     *tls.Config
		handler http.Handler
	}{
		{ch.enrollment, ch.setup, enrollmentHandler(base)},
		{ch.operational, ch.live, AgentHandler(base, ch.verifier)},
	} {
		ln, err := net.Listen("tcp", profile.addr)
		if err != nil {
			for _, prev := range listeners {
				prev.Close()
			}
			return nil, nil, err
		}
		cfg, handler := ch.guardServerIdentity(profile.cfg, profile.handler)
		listeners = append(listeners, tls.NewListener(ln, cfg))
		servers = append(servers, &http.Server{Addr: profile.addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 100 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768})
	}
	return servers, listeners, nil
}
