package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// One immutable proof per tenant signer. Bind the exact signed header, including
// the content, minimum engines and expiration used by the browser bridge.
type catalogProof struct {
	mu      sync.Mutex
	current atomic.Pointer[signedCatalog]
}

type signedCatalog struct {
	key   [48]byte
	proof json.RawMessage
}

func (k *policyIssuer) signCatalog(ctx context.Context, revision int64, header []byte) (json.RawMessage, error) {
	if revision < 1 || len(header) == 0 || len(header) > 1<<20 {
		return nil, errV5
	}
	digest := sha512.Sum384(header)
	body, err := policyBody("catalog", k.org, k.keyset, revision, digest[:])
	if err != nil {
		return nil, err
	}
	key := sha512.Sum384(body)
	cache := &k.catalog
	if current := cache.current.Load(); current != nil && current.key == key {
		return current.proof, nil
	}
	if err := policySigners.acquire(ctx); err != nil {
		return nil, err
	}
	defer policySigners.release()
	// Only admitted workers may wait for a concurrent miss on this tenant.
	// Recheck because the other worker may have just populated the cache.
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if ctx.Err() != nil {
		return nil, errPolicyPending
	}
	if current := cache.current.Load(); current != nil && current.key == key {
		return current.proof, nil
	}
	signature, err := slhdsa.SignDeterministic(&k.slh, slhdsa.NewMessage(body), nil)
	if err != nil {
		return nil, err
	}
	pub := k.slh.PublicKey()
	if !slhdsa.Verify(&pub, slhdsa.NewMessage(body), signature, nil) {
		return nil, errV5
	}
	proof, err := policyEnvelope(body, ed25519.Sign(k.durable, body), signature)
	if err != nil {
		return nil, err
	}
	cache.current.Store(&signedCatalog{key, proof})
	return proof, nil
}

func (a *App) deliverCatalog(w http.ResponseWriter, r *http.Request, org, id string, revision int64, raw, header, signature []byte) error {
	keys := a.config.signedPolicies[org]
	if keys == nil || keys.org != org || a.config.channel == nil || r.TLS == nil {
		return errPolicyPending
	}
	proof, err := keys.signCatalog(r.Context(), revision, header)
	if err != nil {
		return err
	}
	if _, err = a.config.channel.verifier.Verify(*r.TLS, time.Now()); err != nil {
		return errPolicyPending
	}
	tx, tenant, device, err := a.deviceTx(r)
	if err != nil {
		return err
	}
	defer tx.Rollback(r.Context())
	current, content, err := currentDetectionRaw(r.Context(), tx)
	if err != nil {
		return err
	}
	if tenant != org || device != id || current != revision || !bytes.Equal(content, raw) {
		return errPolicyPending
	}
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, 200, map[string]any{"catalog": map[string][]byte{"payload": header, "signature": signature}, "proof": proof})
	return nil
}
