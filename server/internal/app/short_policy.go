package app

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"time"
)

// These short-lived documents already include issuance and expiry. Bind the
// complete original signed envelope to the device and the specific consumer.
// Neither a discovery proof nor a v5 endpoint proof can authorize another route.
func (a *App) sendShortPolicy(w http.ResponseWriter, r *http.Request, org, device, scope string, revision int64, raw []byte) error {
	env := signedEnvelope{base64.StdEncoding.EncodeToString(raw), base64.StdEncoding.EncodeToString(ed25519.Sign(a.policyKey(org), raw))}
	if _, ok := requestDeviceDigest(r); !ok {
		reply(w, http.StatusOK, env)
		return nil
	}
	k := a.config.signedPolicies[org]
	if k == nil || k.org != org || revision < 1 || !uuidPattern.MatchString(device) || len(raw) == 0 {
		return errPolicyPending
	}
	original, err := json.Marshal([2]string{env.Payload, env.Signature})
	if err != nil {
		return err
	}
	digest := sha512.Sum384(original)
	now := time.Now().Unix()
	proof, err := json.Marshal([4]any{device, hex.EncodeToString(digest[:]), now, now + 900})
	if err != nil {
		return err
	}
	body, err := json.Marshal([8]string{"milvago/v2", "freshness", Edition, org, scope, strconv.FormatInt(revision, 10), k.keyset, base64.StdEncoding.EncodeToString(proof)})
	if err != nil {
		return err
	}
	pq, err := k.ml.Sign(rand.Reader, body, &mldsa.Options{})
	if err != nil {
		return err
	}
	pair, err := policyEnvelope(body, ed25519.Sign(k.online, body), pq)
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, map[string]any{"envelope": env, "proof": json.RawMessage(pair)})
	return nil
}
