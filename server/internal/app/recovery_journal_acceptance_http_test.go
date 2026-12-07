package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type acceptanceResponseTransport struct {
	base   http.RoundTripper
	change func([]byte) []byte
}

func (transport acceptanceResponseTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := transport.base.RoundTrip(r)
	if err != nil || r.URL.Path != "/v1/accepted-proof" || response.StatusCode != http.StatusOK {
		return response, err
	}
	wire, err := io.ReadAll(io.LimitReader(response.Body, recoveryJournalAcceptanceLimit+1))
	_ = response.Body.Close()
	if err != nil {
		return nil, err
	}
	wire = transport.change(wire)
	response.Body = io.NopCloser(bytes.NewReader(wire))
	response.ContentLength = int64(len(wire))
	return response, nil
}

func TestRecoveryJournalAcceptanceHTTPRejectsMalformedRequestsAndResponses(t *testing.T) {
	f, original, _, tlsFixture := conditionalDecisionFixture(t)
	ctx := context.Background()
	record, err := original.append(ctx, f.event(t, strings.Repeat("2", 32)))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := verifyRecoveryJournalRecord(original.publicKeys[record.SigningKey], record.SigningKey, original.instance, record.Sequence, record.Previous, record)
	if err != nil {
		t.Fatal(err)
	}
	request := acceptanceRequestFor(t, record, digest)
	wire, _ := json.Marshal(request)
	var calls atomic.Int32
	authority := recoveryJournalHTTPFaultAuthority{appendFunc: f.store.append, headFunc: f.store.head, pageFunc: f.store.page, acceptedFunc: func(ctx context.Context, r recoveryJournalAcceptanceRequest) (recoveryJournalAcceptanceProof, error) {
		calls.Add(1)
		return f.store.acceptedProof(ctx, r)
	}}
	service := startRecoveryJournalHTTPFixture(t, authority, tlsFixture)
	client := conditionalDecisionClient(t, f, service, tlsFixture)
	for i, malformed := range [][]byte{
		[]byte(`{"unknown":1,` + string(wire[1:])), []byte(`{"v":1,` + string(wire[1:])), []byte(`{"v":"1"}`),
		[]byte(`{"accepted":[]}`), []byte("null"), append(bytes.Clone(wire), []byte("{}")...),
		append(bytes.Clone(wire), bytes.Repeat([]byte(" "), recoveryJournalAcceptanceLimit-len(wire)+1)...), []byte{0x89, 'P', 'N', 'G'},
	} {
		t.Run("request-"+strconv.Itoa(i), func(t *testing.T) {
			r, err := http.NewRequestWithContext(ctx, http.MethodPost, service.URL+"/v1/accepted-proof", bytes.NewReader(malformed))
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Content-Type", "application/json")
			response, err := client.http.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != http.StatusBadRequest && response.StatusCode != http.StatusRequestEntityTooLarge {
				t.Fatal("malformed acceptance request reached success", response.StatusCode)
			}
			if calls.Load() != 0 {
				t.Fatal("malformed request reached SQL authority")
			}
		})
	}
	retired := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{91}, 32))
	retiredID := strings.Repeat("9", 32)
	client.publicKeys[retiredID] = retired.Public().(ed25519.PublicKey)
	for _, mode := range []string{"duplicate", "unknown", "oversized", "binary", "signature", "stale", "future", "nonce", "foreign", "retired-key"} {
		t.Run("response-"+mode, func(t *testing.T) {
			changed := *client
			httpClient := *client.http
			changed.http = &httpClient
			httpClient.Transport = acceptanceResponseTransport{client.http.Transport, func(wire []byte) []byte {
				switch mode {
				case "duplicate":
					return []byte(`{"signing_key":"` + client.signingKey + `",` + string(wire[1:]))
				case "unknown":
					return []byte(`{"unknown":true,` + string(wire[1:]))
				case "oversized":
					return append(wire, bytes.Repeat([]byte(" "), recoveryJournalAcceptanceLimit+1)...)
				case "binary":
					return []byte{0x89, 'P', 'N', 'G'}
				}
				var proof recoveryJournalAcceptanceProof
				if json.Unmarshal(wire, &proof) != nil {
					return nil
				}
				key := f.store.privateKey
				switch mode {
				case "signature":
					proof.Signature[0] ^= 1
					wire, _ := json.Marshal(proof)
					return wire
				case "stale":
					proof.Issued = time.Now().Unix() - 5
					proof.Expires = proof.Issued + 5
				case "future":
					proof.Issued = time.Now().Unix() + 10
					proof.Expires = proof.Issued + 5
				case "nonce":
					proof.Request.Challenge = strings.Repeat("f", 64)
				case "foreign":
					proof.Request.Instance = strings.Repeat("f", 32)
				case "retired-key":
					proof.SigningKey = retiredID
					key = retired
				}
				proof.Signature = nil
				unsigned, _ := json.Marshal(proof)
				proof.Signature = ed25519.Sign(key, append([]byte(recoveryJournalAcceptanceDomain), unsigned...))
				wire, _ = json.Marshal(proof)
				return wire
			}}
			if proof, err := changed.acceptedProof(ctx, record, digest); err == nil || len(proof.Signature) != 0 {
				t.Fatal("untrusted HTTP proof escaped as usable acceptance", err)
			}
		})
	}
	if _, err = client.acceptedProof(ctx, record, digest); err != nil {
		t.Fatal("valid fresh source proof refused after negative cases", err)
	}
}
