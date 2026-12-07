package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

var errRecoveryKeycloakEvidence = errors.New("current Keycloak recovery authority could not be verified")

const recoveryKeycloakEpochAttribute = "milvago.recovery_epoch"

// The expected epoch must have been installed on the independently recovered
// current realm. Neither the expected value nor its TLS trust comes from the
// application's PostgreSQL backup.
type recoveryKeycloakAuthority struct {
	origin, realm, clientID, secret, epoch string
	client                                 *http.Client
}

func recoveryKeycloakSegment(value string) bool {
	if len(value) < 1 || len(value) > 128 || value == "." || value == ".." {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func newRecoveryKeycloakAuthority(origin, realm, clientID, secret, epoch string, roots *x509.CertPool) (*recoveryKeycloakAuthority, error) {
	address, err := url.Parse(origin)
	if err != nil || address.Scheme != "https" || address.Hostname() == "" || address.User != nil || address.Opaque != "" ||
		(address.Path != "" && address.Path != "/") || address.RawPath != "" || address.RawQuery != "" ||
		address.ForceQuery || address.Fragment != "" || strings.ContainsAny(origin, "#\\") ||
		!recoveryKeycloakSegment(realm) || !recoveryKeycloakSegment(clientID) || len(secret) < 16 || len(secret) > 256 ||
		!recoveryJournalHex(epoch, 64) || epoch == recoveryJournalRootHash || roots == nil {
		return nil, errRecoveryKeycloakEvidence
	}
	for _, c := range secret {
		if c < 0x21 || c > 0x7e {
			return nil, errRecoveryKeycloakEvidence
		}
	}
	transport := &http.Transport{
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots.Clone()},
		ResponseHeaderTimeout:  3 * time.Second,
		DisableCompression:     true,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &recoveryKeycloakAuthority{origin: "https://" + address.Host, realm: realm,
		clientID: clientID, secret: secret, epoch: epoch, client: client}, nil
}

// A Keycloak representation may have extra fields. Reject duplicate keys
// (including case-folded aliases) without asking it to emit our internal
// canonical wire format.
func scanRecoveryKeycloakJSON(decoder *json.Decoder, depth int, budget *int) bool {
	if depth > 16 || *budget <= 0 {
		return false
	}
	*budget = *budget - 1
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	switch token {
	case json.Delim('{'):
		keys := make(map[string]bool)
		for decoder.More() {
			key, err := decoder.Token()
			name, ok := key.(string)
			name = strings.ToLower(name)
			if err != nil || !ok || keys[name] || !scanRecoveryKeycloakJSON(decoder, depth+1, budget) {
				return false
			}
			keys[name] = true
		}
		end, err := decoder.Token()
		return err == nil && end == json.Delim('}')
	case json.Delim('['):
		for decoder.More() {
			if !scanRecoveryKeycloakJSON(decoder, depth+1, budget) {
				return false
			}
		}
		end, err := decoder.Token()
		return err == nil && end == json.Delim(']')
	default:
		_, delimiter := token.(json.Delim)
		return !delimiter
	}
}

func (source *recoveryKeycloakAuthority) response(request *http.Request, target any, maximum int64) error {
	request.Header.Set("Accept", "application/json")
	response, err := source.client.Do(request)
	if err != nil {
		return errRecoveryKeycloakEvidence
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" {
		return errRecoveryKeycloakEvidence
	}
	wire, err := io.ReadAll(io.LimitReader(response.Body, maximum+1))
	defer clear(wire)
	if err != nil || int64(len(wire)) > maximum || !utf8.Valid(wire) {
		return errRecoveryKeycloakEvidence
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.UseNumber()
	budget := 4096
	if !scanRecoveryKeycloakJSON(decoder, 0, &budget) {
		return errRecoveryKeycloakEvidence
	}
	if _, err = decoder.Token(); err != io.EOF || json.Unmarshal(wire, target) != nil {
		return errRecoveryKeycloakEvidence
	}
	return nil
}

func (source *recoveryKeycloakAuthority) verify(ctx context.Context) error {
	if source == nil || source.client == nil {
		return errRecoveryKeycloakEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	realmPath := "/realms/" + source.realm
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, source.origin+realmPath+"/protocol/openid-connect/token",
		strings.NewReader(url.Values{"grant_type": {"client_credentials"}}.Encode()))
	if err != nil {
		return errRecoveryKeycloakEvidence
	}
	request.SetBasicAuth(url.QueryEscape(source.clientID), url.QueryEscape(source.secret))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var token struct {
		Access string `json:"access_token"`
		Kind   string `json:"token_type"`
		Expiry int    `json:"expires_in"`
	}
	if err = source.response(request, &token, 32<<10); err != nil || len(token.Access) < 1 || len(token.Access) > 8192 ||
		!strings.EqualFold(token.Kind, "bearer") || token.Expiry < 1 || token.Expiry > 900 {
		return errRecoveryKeycloakEvidence
	}
	for _, c := range token.Access {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return errRecoveryKeycloakEvidence
		}
	}
	request, err = http.NewRequestWithContext(ctx, http.MethodGet, source.origin+"/admin"+realmPath, nil)
	if err != nil {
		return errRecoveryKeycloakEvidence
	}
	request.Header.Set("Authorization", "Bearer "+token.Access)
	var realm struct {
		Name       string            `json:"realm"`
		Enabled    bool              `json:"enabled"`
		Attributes map[string]string `json:"attributes"`
	}
	if err = source.response(request, &realm, 256<<10); err != nil || !realm.Enabled ||
		realm.Name != source.realm || realm.Attributes[recoveryKeycloakEpochAttribute] != source.epoch {
		return errRecoveryKeycloakEvidence
	}
	return nil
}
