package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/json"
	"net/http"
	"regexp"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/jackc/pgx/v5"
	"milvago/server/internal/agentchannel"
)

type policyIssuer struct {
	catalog         catalogProof
	org, keyset     string
	durable, online ed25519.PrivateKey
	slh             slhdsa.PrivateKey
	ml              *mldsa.PrivateKey
}

var keyLabel = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// A provisioned per-organization signing secret is independent of the public
// deployment token, the legacy signer, transport credentials and content keys.
func newPolicyIssuer(org, keyset string, seed []byte) (*policyIssuer, error) {
	if !keyLabel.MatchString(org) || org == "publisher" || !keyLabel.MatchString(keyset) || len(seed) != 32 || [32]byte(seed) == [32]byte{} {
		return nil, errV5
	}
	scheme := slhdsa.SHA2_256s.Scheme()
	info, _ := json.Marshal([]string{"milvago/policy/v5", Edition, org, keyset, "ed25519/ed25519/ml-dsa-87/slh-dsa-sha2-256s"})
	material, err := hkdf.Key(sha512.New384, seed, nil, string(info), 96+scheme.SeedSize())
	if err != nil {
		return nil, err
	}
	defer clear(material)
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), material[64:96])
	if err != nil {
		return nil, err
	}
	_, sk := scheme.DeriveKey(material[96:])
	return &policyIssuer{catalogProof{}, org, keyset, ed25519.NewKeyFromSeed(material[:32]), ed25519.NewKeyFromSeed(material[32:64]), sk.(slhdsa.PrivateKey), ml}, nil
}

// Only the signature pair is persisted. Reconstruct the document from current
// tenant data and check both signatures even when PostgreSQL supplied the pair.
func (k *policyIssuer) prepare(revision int64, raw, stored []byte) (*policyBundle, []byte, error) {
	if revision < 1 || len(raw) == 0 || len(raw) > maxPolicyBytes {
		return nil, nil, errV5
	}
	body, err := policyBody("policy", k.org, k.keyset, revision, raw)
	if err != nil {
		return nil, nil, err
	}
	if stored == nil {
		// Concurrent replicas must publish identical bytes for a given revision.
		pq, err := slhdsa.SignDeterministic(&k.slh, slhdsa.NewMessage(body), nil)
		if err != nil {
			return nil, nil, err
		}
		stored = append(ed25519.Sign(k.durable, body), pq...)
	}
	if len(stored) != 64+29792 {
		return nil, nil, errV5
	}
	document, err := policyEnvelope(body, stored[:64], stored[64:])
	if err != nil {
		return nil, nil, err
	}
	pub := k.slh.PublicKey()
	verify := func(b, s []byte) bool { return slhdsa.Verify(&pub, slhdsa.NewMessage(b), s, nil) }
	_, bundle, err := validateBundle(k.org, k.keyset, revision, raw, document, k.durable.Public().(ed25519.PublicKey), verify, k.online, k.ml)
	if err != nil {
		return nil, nil, err
	}
	return bundle, stored, nil
}

type preparedPublication struct {
	verifier   agentchannel.Verifier
	index      policyIndex
	bundle     *policyBundle
	signatures []byte
}

// No slow signing while holding a device row or policy barrier. A second
// transaction rechecks authorization, DLP revision and effective bytes before
// publishing, and refuses a concurrent change instead of recursively retrying.
func (a *App) publishPolicy(w http.ResponseWriter, r *http.Request, tx pgx.Tx, org, id string, revision int64, fields map[string]any) error {
	keys := a.config.signedPolicies[org]
	if a.config.channel == nil || keys == nil || keys.org != org {
		return errPolicyPending
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	index := policyIndex{org, revision, sha512.Sum384(raw)}
	var sig []byte
	err = tx.QueryRow(r.Context(), `SELECT CASE WHEN signed_revision=revision AND signed_keyset=$4 AND signed_digest=$5 THEN signed_pair END
 FROM dlp_device_policy_versions WHERE organization_id=$1 AND device_id=$2 AND revision=$3 AND policy_version=5`, org, id, revision, keys.keyset, index.config[:]).Scan(&sig)
	if err != nil {
		return err
	}
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	return a.policyRetries.publish(r.Context(), policySigners, keys, index, id, raw, sig, r.Header.Get("X-Milvago-Policy-Digest") == "", func(bundle *policyBundle, pair []byte) error {
		return a.servePolicy(w, r, 5, &preparedPublication{a.config.channel.verifier, index, bundle, pair})
	})
}

var errPolicyPending = apiError{503, "policy_pending", "Signed policy unavailable."}

func (ready *preparedPublication) deliver(r *http.Request, tx pgx.Tx, org, id string, revision int64, fields map[string]any) (policyReply, error) {
	raw, err := json.Marshal(fields)
	if err != nil {
		return policyReply{}, err
	}
	if ready.index != (policyIndex{org, revision, sha512.Sum384(raw)}) {
		return policyReply{}, errPolicyPending
	}
	if r.TLS == nil {
		return policyReply{}, errV5
	}
	pin, err := ready.verifier.Verify(*r.TLS, time.Now())
	if err != nil {
		return policyReply{}, errV5
	}
	digest, ok := requestDeviceDigest(r)
	if !ok || !bytes.Equal(digest, devicePinDigest(pin)) {
		return policyReply{}, errV5
	}
	if ready.signatures != nil {
		tag, err := tx.Exec(r.Context(), `UPDATE dlp_device_policy_versions SET signed_revision=$3,signed_keyset=$4,signed_digest=$5,signed_pair=$6
  WHERE organization_id=$1 AND device_id=$2 AND revision=$3 AND policy_version=5`, org, id, revision, ready.bundle.keyset, ready.index.config[:], ready.signatures)
		if err != nil {
			return policyReply{}, err
		}
		if tag.RowsAffected() != 1 {
			return policyReply{}, errPolicyPending
		}
	}
	return ready.bundle.attest(id, r.Header.Get("X-Milvago-Policy-Digest"), time.Now())
}
