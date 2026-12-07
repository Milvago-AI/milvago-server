package app

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"time"
)

const recoveryJournalPageWireLimit = recoveryJournalPageLimit*recoveryJournalWireLimit + 2 + recoveryJournalPageLimit

type recoveryJournalAuthority interface {
	append(context.Context, recoveryJournalEnvelope) (recoveryJournalRecord, error)
	head(context.Context, string) (recoveryJournalHead, error)
	page(context.Context, uint64, string, uint64, string) ([]recoveryJournalRecord, error)
}

type recoveryJournalHeadRequest struct {
	Challenge string `json:"challenge"`
}

type recoveryJournalMembershipProfileRequest struct {
	Sequence uint64 `json:"sequence"`
	Hash     string `json:"hash"`
}

type recoveryJournalPageRequest struct {
	After    uint64 `json:"after"`
	Previous string `json:"previous"`
	Through  uint64 `json:"through"`
	Hash     string `json:"hash"`
}

type recoveryJournalHTTP struct {
	store recoveryJournalAuthority
	pins  map[string]struct{}
	slots chan struct{}
}

func newRecoveryJournalHTTPServer(store recoveryJournalAuthority, certificate tls.Certificate, clients *x509.CertPool, clientPins []string) (*http.Server, error) {
	if store == nil || len(certificate.Certificate) == 0 || certificate.PrivateKey == nil || clients == nil || len(clients.Subjects()) == 0 || len(clientPins) < 1 || len(clientPins) > 8 {
		return nil, errRecoveryJournalEvidence
	}
	handler := &recoveryJournalHTTP{store: store, pins: make(map[string]struct{}, len(clientPins)), slots: make(chan struct{}, 4)}
	for _, pin := range clientPins {
		if !recoveryJournalHex(pin, 64) || pin == recoveryJournalRootHash {
			return nil, errRecoveryJournalEvidence
		}
		handler.pins[pin] = struct{}{}
	}
	protocols := &http.Protocols{}
	protocols.SetHTTP1(true)
	return &http.Server{Handler: handler, Protocols: protocols, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 6 * time.Second,
		WriteTimeout: 8 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192,
		ErrorLog: log.New(io.Discard, "", 0),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, ClientCAs: clients.Clone(),
			ClientAuth: tls.RequireAndVerifyClientCert, SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"}}}, nil
}

func (handler *recoveryJournalHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	refuse := func(status int) { http.Error(w, "recovery journal request refused", status) }
	if r.TLS == nil || r.TLS.Version < tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		refuse(http.StatusForbidden)
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	if leaf == nil || len(leaf.RawSubjectPublicKeyInfo) == 0 || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		refuse(http.StatusForbidden)
		return
	}
	digest := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if _, allowed := handler.pins[hex.EncodeToString(digest[:])]; !allowed {
		refuse(http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" ||
		r.Header.Get("Origin") != "" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Content-Encoding") != "" || len(r.Trailer) != 0 {
		refuse(http.StatusBadRequest)
		return
	}
	if r.URL.Path != "/v1/append" && r.URL.Path != "/v1/conditional-decision" && r.URL.Path != "/v1/accepted-proof" && r.URL.Path != "/v1/head" && r.URL.Path != "/v1/page" && r.URL.Path != "/v1/membership-profile" && r.URL.Path != "/v1/human-genesis" {
		refuse(http.StatusNotFound)
		return
	}
	select {
	case handler.slots <- struct{}{}:
		defer func() { <-handler.slots }()
	default:
		w.Header().Set("Retry-After", "1")
		refuse(http.StatusServiceUnavailable)
		return
	}
	inputLimit := recoveryJournalWireLimit
	if r.URL.Path == "/v1/accepted-proof" {
		inputLimit = recoveryJournalAcceptanceLimit
	}
	r.Body = http.MaxBytesReader(w, r.Body, int64(inputLimit))
	wire, err := io.ReadAll(r.Body)
	if err != nil {
		refuse(http.StatusRequestEntityTooLarge)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	var result any
	switch r.URL.Path {
	case "/v1/accepted-proof":
		var request recoveryJournalAcceptanceRequest
		if decodeRecoveryJournalJSON(wire, &request) != nil || !request.valid() {
			refuse(http.StatusBadRequest)
			return
		}
		source, ok := handler.store.(interface {
			acceptedProof(context.Context, recoveryJournalAcceptanceRequest) (recoveryJournalAcceptanceProof, error)
		})
		if !ok {
			refuse(http.StatusServiceUnavailable)
			return
		}
		result, err = source.acceptedProof(ctx, request)
	case "/v1/append":
		var event recoveryJournalEnvelope
		if decodeRecoveryJournalJSON(wire, &event) != nil || !event.valid() {
			refuse(http.StatusBadRequest)
			return
		}
		result, err = handler.store.append(ctx, event)
	case "/v1/conditional-decision":
		var request recoveryJournalConditionalRequest
		if decodeRecoveryJournalJSON(wire, &request) != nil || !request.Event.valid() || request.Event.ExpectedHash == "" || !recoveryJournalHex(request.Challenge, 64) || request.Challenge == recoveryJournalRootHash {
			refuse(http.StatusBadRequest)
			return
		}
		source, ok := handler.store.(interface {
			appendDecision(context.Context, recoveryJournalEnvelope, string) (recoveryJournalRecord, error)
		})
		if !ok {
			refuse(http.StatusServiceUnavailable)
			return
		}
		record, appendErr := source.appendDecision(ctx, request.Event, request.Challenge)
		var rejected *recoveryJournalDecisionRejected
		if errors.As(appendErr, &rejected) && rejected != nil {
			proof := rejected.proof
			result = recoveryJournalConditionalOutcome{Rejection: &proof}
		} else if appendErr != nil {
			err = appendErr
		} else {
			result = recoveryJournalConditionalOutcome{Record: &record}
		}
	case "/v1/head":
		var request recoveryJournalHeadRequest
		if decodeRecoveryJournalJSON(wire, &request) != nil || !recoveryJournalHex(request.Challenge, 64) || request.Challenge == recoveryJournalRootHash {
			refuse(http.StatusBadRequest)
			return
		}
		result, err = handler.store.head(ctx, request.Challenge)
	case "/v1/membership-profile":
		var request recoveryJournalMembershipProfileRequest
		if decodeRecoveryJournalJSON(wire, &request) != nil || request.Sequence == 0 || !recoveryJournalCheckpoint(request.Sequence, request.Hash) {
			refuse(http.StatusBadRequest)
			return
		}
		source, ok := handler.store.(interface {
			membershipProfile(context.Context, uint64, string) (recoveryJournalRecord, error)
		})
		if !ok {
			refuse(http.StatusServiceUnavailable)
			return
		}
		result, err = source.membershipProfile(ctx, request.Sequence, request.Hash)
	case "/v1/human-genesis":
		var request recoveryJournalMembershipProfileRequest
		if decodeRecoveryJournalJSON(wire, &request) != nil || request.Sequence == 0 || !recoveryJournalCheckpoint(request.Sequence, request.Hash) {
			refuse(http.StatusBadRequest)
			return
		}
		source, ok := handler.store.(interface {
			humanGenesis(context.Context, uint64, string) (recoveryJournalRecord, error)
		})
		if !ok {
			refuse(http.StatusServiceUnavailable)
			return
		}
		result, err = source.humanGenesis(ctx, request.Sequence, request.Hash)
	case "/v1/page":
		var request recoveryJournalPageRequest
		if decodeRecoveryJournalJSON(wire, &request) != nil || !recoveryJournalCheckpoint(request.After, request.Previous) ||
			!recoveryJournalCheckpoint(request.Through, request.Hash) || request.After > request.Through || (request.After == request.Through && request.Previous != request.Hash) {
			refuse(http.StatusBadRequest)
			return
		}
		result, err = handler.store.page(ctx, request.After, request.Previous, request.Through, request.Hash)
	}
	if err != nil {
		status := http.StatusServiceUnavailable
		if errors.Is(err, errRecoveryJournalConflict) {
			status = http.StatusConflict
		} else if errors.Is(err, errRecoveryJournalHeadChanged) {
			status = http.StatusPreconditionFailed
		}
		if status != http.StatusPreconditionFailed {
			w.Header().Set("Retry-After", "1")
		}
		refuse(status)
		return
	}
	encoded, err := json.Marshal(result)
	limit := recoveryJournalWireLimit
	if r.URL.Path == "/v1/accepted-proof" {
		limit = recoveryJournalAcceptanceLimit
	}
	if r.URL.Path == "/v1/page" {
		limit = recoveryJournalPageWireLimit
	}
	if err != nil || len(encoded) > limit {
		refuse(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encoded)
}
