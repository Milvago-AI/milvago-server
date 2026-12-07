package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

type recoveryJournalClient struct {
	http       *http.Client
	endpoint   string
	instance   string
	signingKey string
	publicKeys map[string]ed25519.PublicKey
}

func newRecoveryJournalClient(endpoint, instance, signingKey string, publicKeys map[string]ed25519.PublicKey, certificate tls.Certificate, roots *x509.CertPool) (*recoveryJournalClient, error) {
	address, err := url.Parse(endpoint)
	if err != nil || address.Scheme != "https" || address.Hostname() == "" || address.User != nil || address.Opaque != "" || address.RawQuery != "" || address.ForceQuery ||
		address.Fragment != "" || address.RawFragment != "" || address.RawPath != "" || (address.Path != "" && address.Path != "/") ||
		!recoveryJournalHex(instance, 32) || !recoveryJournalHex(signingKey, 32) || len(publicKeys) < 1 || len(publicKeys) > recoveryJournalKeyLimit ||
		len(publicKeys[signingKey]) != ed25519.PublicKeySize || len(certificate.Certificate) == 0 || certificate.PrivateKey == nil || roots == nil || len(roots.Subjects()) == 0 {
		return nil, errRecoveryJournalEvidence
	}
	keys := make(map[string]ed25519.PublicKey, len(publicKeys))
	for id, key := range publicKeys {
		if !recoveryJournalHex(id, 32) || len(key) != ed25519.PublicKeySize {
			return nil, errRecoveryJournalEvidence
		}
		keys[id] = bytes.Clone(key)
	}
	protocols := &http.Protocols{}
	protocols.SetHTTP1(true)
	transport := &http.Transport{Proxy: nil, Protocols: protocols, DisableCompression: true, MaxConnsPerHost: 4,
		MaxIdleConns: 4, MaxIdleConnsPerHost: 4, IdleConnTimeout: 10 * time.Second, TLSHandshakeTimeout: 2 * time.Second,
		ResponseHeaderTimeout: 6 * time.Second, MaxResponseHeaderBytes: 8192,
		DialContext:     (&net.Dialer{Timeout: 2 * time.Second, KeepAlive: 10 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots.Clone(), Certificates: []tls.Certificate{certificate}, SessionTicketsDisabled: true}}
	return &recoveryJournalClient{endpoint: "https://" + address.Host, instance: instance, signingKey: signingKey, publicKeys: keys,
		http: &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (client *recoveryJournalClient) request(ctx context.Context, path string, input, output any, limit int) error {
	wire, err := json.Marshal(input)
	if err != nil || len(wire) > recoveryJournalWireLimit {
		return errRecoveryJournalEvidence
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, client.endpoint+path, bytes.NewReader(wire))
	if err != nil {
		return errRecoveryJournalEvidence
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.http.Do(request)
	if err != nil {
		// Transport errors can contain endpoint addresses. Do not propagate them to logs.
		return errRecoveryJournalEvidence
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusConflict {
		return errRecoveryJournalConflict
	}
	if response.StatusCode == http.StatusPreconditionFailed {
		return errRecoveryJournalHeadChanged
	}
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Content-Encoding") != "" {
		return errRecoveryJournalEvidence
	}
	wire, err = io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil || len(wire) < 2 || len(wire) > limit {
		return errRecoveryJournalEvidence
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(output); err != nil {
		return errRecoveryJournalEvidence
	}
	canonical, err := json.Marshal(output)
	if err != nil || !bytes.Equal(wire, canonical) {
		return errRecoveryJournalEvidence
	}
	return nil
}

func (client *recoveryJournalClient) append(ctx context.Context, event recoveryJournalEnvelope) (recoveryJournalRecord, error) {
	if !event.valid() || event.Instance != client.instance {
		return recoveryJournalRecord{}, errRecoveryJournalEvidence
	}
	var record recoveryJournalRecord
	if err := client.request(ctx, "/v1/append", event, &record, recoveryJournalWireLimit); err != nil {
		return recoveryJournalRecord{}, err
	}
	if _, err := verifyRecoveryJournalRecord(client.publicKeys[record.SigningKey], record.SigningKey, client.instance, record.Sequence, record.Previous, record); err != nil {
		return recoveryJournalRecord{}, err
	}
	wanted, _ := json.Marshal(event)
	actual, _ := json.Marshal(record.Envelope)
	if !bytes.Equal(wanted, actual) {
		return recoveryJournalRecord{}, errRecoveryJournalEvidence
	}
	return record, nil
}

func (client *recoveryJournalClient) head(ctx context.Context, minimum uint64, pinnedHash string) (recoveryJournalHead, error) {
	if !recoveryJournalCheckpoint(minimum, pinnedHash) {
		return recoveryJournalHead{}, errRecoveryJournalEvidence
	}
	challenge, err := newRecoveryJournalChallenge()
	if err != nil {
		return recoveryJournalHead{}, err
	}
	var head recoveryJournalHead
	if err := client.request(ctx, "/v1/head", recoveryJournalHeadRequest{Challenge: challenge}, &head, recoveryJournalWireLimit); err != nil {
		return recoveryJournalHead{}, err
	}
	if err := verifyRecoveryJournalHead(client.publicKeys[client.signingKey], client.signingKey, client.instance, challenge, minimum, pinnedHash, head, time.Now()); err != nil {
		return recoveryJournalHead{}, err
	}
	return head, nil
}

// The immutable binding is selected by a signature-covered head pointer. The
// replay controller still obtains a new head before releasing traffic.
func (client *recoveryJournalClient) membershipProfile(ctx context.Context, head recoveryJournalHead) (recoveryJournalRecord, bool, error) {
	if err := verifyRecoveryJournalHead(client.publicKeys[client.signingKey], client.signingKey, client.instance, head.Challenge, 0, recoveryJournalRootHash, head, time.Unix(head.Issued, 0)); err != nil {
		return recoveryJournalRecord{}, false, err
	}
	if head.ProfileSequence == 0 {
		return recoveryJournalRecord{}, false, nil
	}
	var record recoveryJournalRecord
	if err := client.request(ctx, "/v1/membership-profile", recoveryJournalMembershipProfileRequest{Sequence: head.ProfileSequence, Hash: head.ProfileHash}, &record, recoveryJournalWireLimit); err != nil {
		return recoveryJournalRecord{}, false, err
	}
	hash, err := verifyRecoveryJournalRecord(client.publicKeys[record.SigningKey], record.SigningKey, client.instance, head.ProfileSequence, record.Previous, record)
	if err != nil || hash != head.ProfileHash || record.Envelope.Kind != "membership_profile" {
		return recoveryJournalRecord{}, false, errRecoveryJournalEvidence
	}
	return record, true, nil
}

func (client *recoveryJournalClient) page(ctx context.Context, after uint64, previous string, head recoveryJournalHead) ([]recoveryJournalRecord, error) {
	if !recoveryJournalCheckpoint(after, previous) || after > head.Sequence || (after == head.Sequence && previous != head.Hash) {
		return nil, errRecoveryJournalEvidence
	}
	// The head's challenge was checked by head(). Pages may outlive its short freshness
	// window; the replay controller must obtain a new head before opening traffic.
	if err := verifyRecoveryJournalHead(client.publicKeys[client.signingKey], client.signingKey, client.instance, head.Challenge, 0, recoveryJournalRootHash, head, time.Unix(head.Issued, 0)); err != nil {
		return nil, err
	}
	var records []recoveryJournalRecord
	if err := client.request(ctx, "/v1/page", recoveryJournalPageRequest{After: after, Previous: previous, Through: head.Sequence, Hash: head.Hash}, &records, recoveryJournalPageWireLimit); err != nil {
		return nil, err
	}
	expected := min(head.Sequence-after, uint64(recoveryJournalPageLimit))
	if uint64(len(records)) != expected || records == nil {
		return nil, errRecoveryJournalEvidence
	}
	for n, record := range records {
		var err error
		previous, err = verifyRecoveryJournalRecord(client.publicKeys[record.SigningKey], record.SigningKey, client.instance, after+uint64(n)+1, previous, record)
		if err != nil {
			return nil, err
		}
	}
	if after+expected == head.Sequence && previous != head.Hash {
		return nil, errRecoveryJournalEvidence
	}
	return records, nil
}
