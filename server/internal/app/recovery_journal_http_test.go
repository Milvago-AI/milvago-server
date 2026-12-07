package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type recoveryJournalTLSFixture struct {
	ca                          []byte
	roots                       *x509.CertPool
	server, client, otherClient tls.Certificate
	clientPin                   string
}

func newRecoveryJournalTLSFixture(t *testing.T) recoveryJournalTLSFixture {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic-recovery-ca"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	wire, err := x509.CreateCertificate(rand.Reader, ca, ca, public, private)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(wire)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	issue := func(serial int64, server bool) tls.Certificate {
		t.Helper()
		public, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if server {
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		wire, err := x509.CreateCertificate(rand.Reader, leaf, ca, public, private)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err = x509.ParseCertificate(wire)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{wire}, PrivateKey: key, Leaf: leaf}
	}
	f := recoveryJournalTLSFixture{ca: bytes.Clone(ca.Raw), roots: roots, server: issue(2, true), client: issue(3, false), otherClient: issue(4, false)}
	digest := sha256.Sum256(f.client.Leaf.RawSubjectPublicKeyInfo)
	f.clientPin = hex.EncodeToString(digest[:])
	return f
}

func startRecoveryJournalHTTPFixture(t *testing.T, authority recoveryJournalAuthority, tlsFixture recoveryJournalTLSFixture) *httptest.Server {
	t.Helper()
	server, err := newRecoveryJournalHTTPServer(authority, tlsFixture.server, tlsFixture.roots, []string{tlsFixture.clientPin})
	if err != nil {
		t.Fatal(err)
	}
	fixture := httptest.NewUnstartedServer(server.Handler)
	fixture.Config, fixture.TLS = server, server.TLSConfig
	fixture.StartTLS()
	t.Cleanup(fixture.Close)
	return fixture
}

func TestRecoveryJournalHTTPMutualTLSAndSignedClientUseRealStorage(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, f.store, tlsFixture)
	newClient := func(cert tls.Certificate, roots *x509.CertPool) *recoveryJournalClient {
		t.Helper()
		client, err := newRecoveryJournalClient(service.URL, f.store.instance, f.store.signingKey, f.store.publicKeys, cert, roots)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.http.CloseIdleConnections)
		return client
	}
	client := newClient(tlsFixture.client, tlsFixture.roots)
	ctx := context.Background()
	event := f.event(t, strings.Repeat("2", 32))
	record, err := client.append(ctx, event)
	if err != nil || record.Sequence != 1 {
		t.Fatal("authenticated client failed to obtain a durable signed receipt", err)
	}
	if duplicate, err := client.append(ctx, event); err != nil || !bytes.Equal(duplicate.Signature, record.Signature) {
		t.Fatal("lost acknowledgement retry changed the immutable receipt", err)
	}
	if _, err := client.append(ctx, f.event(t, event.EventID)); !errors.Is(err, errRecoveryJournalConflict) {
		t.Fatal("ciphertext conflict was not retained across TLS", err)
	}
	head, err := client.head(ctx, 0, recoveryJournalRootHash)
	if err != nil || head.Sequence != 1 {
		t.Fatal("client did not authenticate the current external head", err)
	}
	page, err := client.page(ctx, 0, recoveryJournalRootHash, head)
	if err != nil || len(page) != 1 || page[0].Envelope.EventID != event.EventID {
		t.Fatal("TLS page changed the attested journal chain", err)
	}
	if page, err := client.page(ctx, head.Sequence, head.Hash, head); err != nil || len(page) != 0 {
		t.Fatal("TLS completed replay failed to terminate", err)
	}
	if _, err := newClient(tlsFixture.otherClient, tlsFixture.roots).head(ctx, 0, recoveryJournalRootHash); err == nil {
		t.Fatal("CA-valid unpinned client was admitted")
	}
	untrusted := newRecoveryJournalTLSFixture(t)
	if _, err := newClient(untrusted.client, tlsFixture.roots).head(ctx, 0, recoveryJournalRootHash); err == nil {
		t.Fatal("untrusted client certificate was admitted")
	}
	if _, err := newClient(tlsFixture.client, untrusted.roots).head(ctx, 0, recoveryJournalRootHash); err == nil {
		t.Fatal("untrusted journal server was admitted")
	}
	transport := client.http.Transport.(*http.Transport).Clone()
	transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	transport.TLSClientConfig.Certificates = nil
	withoutCertificate := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	t.Cleanup(withoutCertificate.CloseIdleConnections)
	if response, err := withoutCertificate.Post(service.URL+"/v1/head", "application/json", strings.NewReader(`{"challenge":"`+strings.Repeat("3", 64)+`"}`)); err == nil {
		response.Body.Close()
		t.Fatal("missing client certificate was admitted")
	}
	for _, spec := range []struct{ path, body, origin, encoding string }{
		{"/v1/head", `{"challenge":"` + strings.Repeat("3", 64) + `","challenge":"` + strings.Repeat("4", 64) + `"}`, "", ""},
		{"/v1/head?ignored=1", `{}`, "", ""},
		{"/v1/head", `{}`, "https://synthetic.invalid", ""},
		{"/v1/head", `{}`, "", "gzip"},
		{"/v1/head", strings.Repeat("x", recoveryJournalWireLimit+1), "", ""},
		{"/v1/page", `{"after":0,"previous":"` + recoveryJournalRootHash + `","through":0,"hash":"` + strings.Repeat("3", 64) + `"}`, "", ""},
	} {
		request, err := http.NewRequest(http.MethodPost, service.URL+spec.path, strings.NewReader(spec.body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", spec.origin)
		request.Header.Set("Content-Encoding", spec.encoding)
		response, err := client.http.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusBadRequest && response.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatal("malformed authenticated request reached authority", response.StatusCode)
		}
	}
}

type recoveryJournalHTTPFaultAuthority struct {
	acceptedFunc func(context.Context, recoveryJournalAcceptanceRequest) (recoveryJournalAcceptanceProof, error)
	appendFunc   func(context.Context, recoveryJournalEnvelope) (recoveryJournalRecord, error)
	headFunc     func(context.Context, string) (recoveryJournalHead, error)
	pageFunc     func(context.Context, uint64, string, uint64, string) ([]recoveryJournalRecord, error)
}

func (f recoveryJournalHTTPFaultAuthority) acceptedProof(ctx context.Context, request recoveryJournalAcceptanceRequest) (recoveryJournalAcceptanceProof, error) {
	if f.acceptedFunc == nil {
		return recoveryJournalAcceptanceProof{}, errRecoveryJournalEvidence
	}
	return f.acceptedFunc(ctx, request)
}

func (f recoveryJournalHTTPFaultAuthority) append(ctx context.Context, event recoveryJournalEnvelope) (recoveryJournalRecord, error) {
	return f.appendFunc(ctx, event)
}
func (f recoveryJournalHTTPFaultAuthority) head(ctx context.Context, challenge string) (recoveryJournalHead, error) {
	return f.headFunc(ctx, challenge)
}
func (f recoveryJournalHTTPFaultAuthority) page(ctx context.Context, after uint64, previous string, through uint64, hash string) ([]recoveryJournalRecord, error) {
	return f.pageFunc(ctx, after, previous, through, hash)
}

func TestRecoveryJournalHTTPClientRejectsReplayedHeadAndChangedReceipt(t *testing.T) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{17}, ed25519.SeedSize))
	signingKey := strings.Repeat("4", 32)
	instance := strings.Repeat("1", 32)
	event, err := sealRecoveryJournalEvent(bytes.Repeat([]byte{23}, 32), recoveryJournalTestEvent(), []byte(`{"synthetic":true}`))
	if err != nil {
		t.Fatal(err)
	}
	wrongEvent := event
	wrongEvent.EventID = strings.Repeat("9", 32)
	record, err := signRecoveryJournalRecord(private, recoveryJournalRecord{Envelope: wrongEvent, SigningKey: signingKey, Sequence: 1, Previous: recoveryJournalRootHash})
	if err != nil {
		t.Fatal(err)
	}
	oldHead, err := signRecoveryJournalHead(private, signingKey, instance, 0, recoveryJournalRootHash, strings.Repeat("a", 64), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	authority := recoveryJournalHTTPFaultAuthority{
		appendFunc: func(context.Context, recoveryJournalEnvelope) (recoveryJournalRecord, error) { return record, nil },
		headFunc:   func(context.Context, string) (recoveryJournalHead, error) { return oldHead, nil },
	}
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, authority, tlsFixture)
	client, err := newRecoveryJournalClient(service.URL, instance, signingKey, map[string]ed25519.PublicKey{signingKey: private.Public().(ed25519.PublicKey)}, tlsFixture.client, tlsFixture.roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.http.CloseIdleConnections)
	if _, err := client.append(context.Background(), event); err == nil {
		t.Fatal("valid signature on a different event replaced an append receipt")
	}
	if _, err := client.head(context.Background(), 0, recoveryJournalRootHash); err == nil {
		t.Fatal("previous challenge's signed head was accepted as current authority")
	}
}

func TestRecoveryJournalHTTPSaturatedHandlersRefuseBeforeAuthorityAndRecover(t *testing.T) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{17}, ed25519.SeedSize))
	signingKey, instance := strings.Repeat("4", 32), strings.Repeat("1", 32)
	entered, release := make(chan struct{}, 4), make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	authority := recoveryJournalHTTPFaultAuthority{headFunc: func(ctx context.Context, challenge string) (recoveryJournalHead, error) {
		entered <- struct{}{}
		select {
		case <-release:
			return signRecoveryJournalHead(private, signingKey, instance, 0, recoveryJournalRootHash, challenge, time.Now())
		case <-ctx.Done():
			return recoveryJournalHead{}, ctx.Err()
		}
	}}
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, authority, tlsFixture)
	newClient := func() *recoveryJournalClient {
		t.Helper()
		client, err := newRecoveryJournalClient(service.URL, instance, signingKey, map[string]ed25519.PublicKey{signingKey: private.Public().(ed25519.PublicKey)}, tlsFixture.client, tlsFixture.roots)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.http.CloseIdleConnections)
		return client
	}
	client := newClient()
	results := make(chan error, 4)
	for range 4 {
		go func() {
			_, err := client.head(context.Background(), 0, recoveryJournalRootHash)
			results <- err
		}()
	}
	for range 4 {
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("admitted TLS request did not reach authority")
		}
	}
	// A separate transport avoids testing the client's own four-connection queue.
	overflow := newClient()
	response, err := overflow.http.Post(service.URL+"/v1/head", "application/json", strings.NewReader(`{"challenge":"`+strings.Repeat("a", 64)+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Retry-After") != "1" || len(entered) != 0 {
		t.Fatal("saturated journal started an extra authority operation", response.StatusCode)
	}
	releaseOnce.Do(func() { close(release) })
	for range 4 {
		select {
		case err := <-results:
			if err != nil {
				t.Fatal("admitted journal operation was lost", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("admitted journal operation did not drain")
		}
	}
	if _, err := overflow.head(context.Background(), 0, recoveryJournalRootHash); err != nil {
		t.Fatal("journal capacity was not released after completion", err)
	}
}

func TestRecoveryJournalHTTPClientRejectsIncompleteAndAlteredPages(t *testing.T) {
	record, private, _ := recoveryJournalTestRecord(t)
	hash, err := verifyRecoveryJournalRecord(private.Public().(ed25519.PublicKey), record.SigningKey, record.Envelope.Instance, 1, recoveryJournalRootHash, record)
	if err != nil {
		t.Fatal(err)
	}
	head, err := signRecoveryJournalHead(private, record.SigningKey, record.Envelope.Instance, 1, hash, strings.Repeat("a", 64), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tlsFixture := newRecoveryJournalTLSFixture(t)
	for _, variant := range []string{"omitted", "duplicated", "ciphertext", "signature", "sequence"} {
		t.Run(variant, func(t *testing.T) {
			changed := record
			changed.Envelope.Ciphertext = bytes.Clone(record.Envelope.Ciphertext)
			changed.Signature = bytes.Clone(record.Signature)
			page := []recoveryJournalRecord{changed}
			switch variant {
			case "omitted":
				page = []recoveryJournalRecord{}
			case "duplicated":
				page = append(page, changed)
			case "ciphertext":
				page[0].Envelope.Ciphertext[0] ^= 1
			case "signature":
				page[0].Signature[0] ^= 1
			case "sequence":
				page[0].Sequence++
			}
			authority := recoveryJournalHTTPFaultAuthority{pageFunc: func(context.Context, uint64, string, uint64, string) ([]recoveryJournalRecord, error) {
				return page, nil
			}}
			service := startRecoveryJournalHTTPFixture(t, authority, tlsFixture)
			client, err := newRecoveryJournalClient(service.URL, record.Envelope.Instance, record.SigningKey, map[string]ed25519.PublicKey{record.SigningKey: private.Public().(ed25519.PublicKey)}, tlsFixture.client, tlsFixture.roots)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.http.CloseIdleConnections)
			if records, err := client.page(context.Background(), 0, recoveryJournalRootHash, head); err == nil || records != nil {
				t.Fatal("unverified partial page escaped to the replay target", err)
			}
		})
	}
}
