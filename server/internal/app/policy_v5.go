package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"
)

var errV5 = errors.New("signed policy unavailable")

// A bundle is immutable after validation. The publisher prepares and verifies
// the slow signature outside the device transaction. Replacing a bundle must
// atomically replace its attestation keys and the validated configuration.
type policyBundle struct {
	document json.RawMessage
	digest   string
	online   ed25519.PrivateKey
	ml       *mldsa.PrivateKey
	keyset   string
	org      string
	revision int64
}

type policyIndex struct {
	org      string
	revision int64
	config   [48]byte
}

type policyReply struct {
	Revision int64           `json:"revision"`
	Document json.RawMessage `json:"document"`
	Proof    json.RawMessage `json:"proof"`
}

func policyBody(kind, org, keyset string, revision int64, payload []byte) ([]byte, error) {
	return json.Marshal([8]string{"milvago/v2", kind, Edition, org, "endpoint", strconv.FormatInt(revision, 10), keyset, base64.StdEncoding.EncodeToString(payload)})
}

func policyEnvelope(body, sig, pq []byte) ([]byte, error) {
	return json.Marshal([3][]byte{body, sig, pq})
}

// verifySLH is supplied by the approved FIPS 205 verifier bound to this
// organization's pinned key. No signature algorithm is chosen by the document.
func validateBundle(org, keyset string, revision int64, config, document []byte, durable ed25519.PublicKey,
	verifySLH func([]byte, []byte) bool, online ed25519.PrivateKey, ml *mldsa.PrivateKey) (policyIndex, *policyBundle, error) {
	if org == "" || org == "publisher" || keyset == "" || revision <= 0 || len(config) == 0 || len(config) > maxPolicyBytes ||
		len(document) > 832<<10 || len(durable) != ed25519.PublicKeySize || len(online) != ed25519.PrivateKeySize ||
		verifySLH == nil || ml == nil || ml.PublicKey().Parameters() != mldsa.MLDSA87() || bytes.Equal(online[32:], durable) || !bytes.Equal(online, ed25519.NewKeyFromSeed(online[:32])) {
		return policyIndex{}, nil, errV5
	}
	var fields [3][]byte
	if err := json.Unmarshal(document, &fields); err != nil {
		return policyIndex{}, nil, errV5
	}
	canonical, err := json.Marshal(fields)
	if err != nil || !bytes.Equal(canonical, document) {
		return policyIndex{}, nil, errV5
	}
	body, err := policyBody("policy", org, keyset, revision, config)
	if err != nil || !bytes.Equal(fields[0], body) || len(fields[2]) != 29792 ||
		!ed25519.Verify(durable, body, fields[1]) || !verifySLH(body, fields[2]) {
		return policyIndex{}, nil, errV5
	}
	digest := sha512.Sum384(canonical)
	b := &policyBundle{canonical, hex.EncodeToString(digest[:]), bytes.Clone(online), ml, keyset, org, revision}
	return policyIndex{org, revision, sha512.Sum384(config)}, b, nil
}

func (b *policyBundle) attest(device, known string, now time.Time) (policyReply, error) {
	if device == "" || now.Unix() <= 0 {
		return policyReply{}, errV5
	}
	proof, err := json.Marshal([4]any{device, b.digest, now.Unix(), now.Add(15 * time.Minute).Unix()})
	if err != nil {
		return policyReply{}, err
	}
	body, err := policyBody("freshness", b.org, b.keyset, b.revision, proof)
	if err != nil {
		return policyReply{}, err
	}
	sig, err := b.ml.Sign(rand.Reader, body, &mldsa.Options{})
	if err != nil {
		return policyReply{}, err
	}
	raw, err := policyEnvelope(body, ed25519.Sign(b.online, body), sig)
	if err != nil {
		return policyReply{}, err
	}
	result := policyReply{Revision: b.revision, Proof: raw}
	if known != b.digest {
		result.Document = b.document
	}
	return result, nil
}

func (a *App) v5Policy(w http.ResponseWriter, r *http.Request) {
	if _, ok := requestDeviceDigest(r); !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	a.deviceFirst(func(w http.ResponseWriter, r *http.Request) {
		if err := a.versionedPolicyRequest(w, r, 5); err != nil {
			a.fail(w, err)
		}
	})(w, r)
}
