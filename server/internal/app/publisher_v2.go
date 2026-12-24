package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
)

var errPublisher = errors.New("invalid hybrid publisher document")

type publisherTrust struct {
	keyset, generation string
	classic            ed25519.PublicKey
	pq                 slhdsa.PublicKey
}

// Missing publisher trust must never enable unsigned distribution on a
// hybrid server, even if the installer directory appears after startup.
func (c *Config) publisherReady() bool {
	return c.publisherV2 != nil || (c.channel == nil && len(c.previousUpdateKey) == 0)
}

// The retired key may authenticate a single hop to the configured active
// key. It is never consulted for an installer, release or runtime manifest.
func (c *Config) acceptsTransition(payload, signature []byte, now time.Time) bool {
	if len(c.previousUpdateKey) != ed25519.PublicKeySize || c.publisherV2 == nil ||
		len(c.UpdatePublicKey) != ed25519.PublicKeySize || !ed25519.Verify(c.previousUpdateKey, payload, signature) {
		return false
	}
	value, err := decodeDLPJSONLimits(payload, 2, 4)
	object, ok := value.(map[string]any)
	if err != nil || !ok || len(object) != 2 || object["next_public_key"] != base64.StdEncoding.EncodeToString(c.UpdatePublicKey) {
		return false
	}
	stamp, ok := object["expires_at"].(string)
	expiry, err := time.Parse(time.RFC3339Nano, stamp)
	return ok && err == nil && expiry.After(now)
}

func (c *Config) acceptsPublisher(root *os.Root, kind, scope string, env signedEnvelope) bool {
	if c.publisherV2 == nil {
		return c.publisherReady()
	}
	name := Edition + "-anchor.v2.json"
	if kind == "release" {
		name = Edition + "-" + scope + "-update.v2.json"
	}
	doc, err := readPublisherDocument(root, name)
	return err == nil && c.publisherV2.verify(kind, scope, env, doc) == nil
}

// Public distribution keys must not be reproducible by the online policy
// signer. Compare the public halves, never export or log private material.
func (c *Config) checkPublisherSeparation() error {
	if c.publisherV2 == nil {
		return nil
	}
	reserved := []ed25519.PublicKey{c.publisherV2.classic, c.UpdatePublicKey, c.previousUpdateKey}
	reused := func(public []byte) bool {
		for _, k := range reserved {
			if len(k) == ed25519.PublicKeySize && bytes.Equal(public, k) {
				return true
			}
		}
		return false
	}
	if reused(c.PublisherPublicKey) || (len(c.SigningKey) == ed25519.PrivateKeySize && reused(c.SigningKey[ed25519.SeedSize:])) {
		return errPublisher
	}
	for _, issuer := range c.signedPolicies {
		if issuer == nil || len(issuer.durable) != ed25519.PrivateKeySize || len(issuer.online) != ed25519.PrivateKeySize ||
			reused(issuer.durable[ed25519.SeedSize:]) || reused(issuer.online[ed25519.SeedSize:]) {
			return errPublisher
		}
		key := issuer.slh.PublicKey()
		if key.Equal(c.publisherV2.pq) {
			return errPublisher
		}
	}
	return nil
}

func parsePublisher(input string) (*publisherTrust, error) {
	fields := strings.Split(input, ":")
	if len(fields) != 4 || !keyLabel.MatchString(fields[0]) {
		return nil, errPublisher
	}
	generation, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil || generation == 0 || strconv.FormatUint(generation, 10) != fields[1] {
		return nil, errPublisher
	}
	classic, err := base64.StdEncoding.Strict().DecodeString(fields[2])
	if err != nil || len(classic) != 32 || base64.StdEncoding.EncodeToString(classic) != fields[2] || [32]byte(classic) == [32]byte{} {
		return nil, errPublisher
	}
	pq, err := base64.StdEncoding.Strict().DecodeString(fields[3])
	if err != nil || len(pq) != 64 || base64.StdEncoding.EncodeToString(pq) != fields[3] || [64]byte(pq) == [64]byte{} {
		return nil, errPublisher
	}
	pub, err := slhdsa.SHA2_256s.Scheme().UnmarshalBinaryPublicKey(pq)
	if err != nil {
		return nil, errPublisher
	}
	return &publisherTrust{fields[0], fields[1], classic, pub.(slhdsa.PublicKey)}, nil
}

// The signed companion commits to the exact legacy payload AND its signature.
// Keep the original application checks, including version and package hashes.
func (p *publisherTrust) verify(kind, scope string, env signedEnvelope, document []byte) error {
	if p == nil || len(document) > 128<<10 || !keyLabel.MatchString(scope) {
		return errPublisher
	}
	payload, err := json.Marshal([2]string{env.Payload, env.Signature})
	if err != nil || len(payload) > 32768 {
		return errPublisher
	}
	return p.verifyBytes(kind, scope, payload, document)
}

func (p *publisherTrust) verifyBytes(kind, scope string, payload, document []byte) error {
	if p == nil || len(document) > 128<<10 || len(payload) > 32768 || !keyLabel.MatchString(scope) {
		return errPublisher
	}
	body, err := json.Marshal([8]string{"milvago/v2", kind, Edition, "publisher", scope, p.generation, p.keyset, base64.StdEncoding.EncodeToString(payload)})
	if err != nil {
		return errPublisher
	}
	var parts [3][]byte
	if json.Unmarshal(document, &parts) != nil || !bytes.Equal(parts[0], body) || len(parts[1]) != 64 || len(parts[2]) != 29792 {
		return errPublisher
	}
	canonical, err := json.Marshal(parts)
	if err != nil || !bytes.Equal(document, canonical) || !ed25519.Verify(p.classic, body, parts[1]) || !slhdsa.Verify(&p.pq, slhdsa.NewMessage(body), parts[2], nil) {
		return errPublisher
	}
	return nil
}

func (a *App) sendPublisher(w http.ResponseWriter, r *http.Request, kind, scope string, env signedEnvelope) {
	if _, hybrid := requestDeviceDigest(r); !hybrid {
		reply(w, 200, env)
		return
	}
	fail := func() { a.fail(w, apiError{503, "publisher_unavailable", "Signed publisher document unavailable."}) }
	name := Edition + "-anchor.v2.json"
	if kind == "release" {
		if !validUpdateTarget(Edition, scope) {
			fail()
			return
		}
		name = Edition + "-" + scope + "-update.v2.json"
	}
	root, err := installerRoot()
	if err != nil {
		fail()
		return
	}
	defer root.Close()
	doc, err := readPublisherDocument(root, name)
	if err != nil || a.config.publisherV2.verify(kind, scope, env, doc) != nil {
		fail()
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	_, _ = w.Write(doc)
}

func readPublisherDocument(root *os.Root, name string) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128<<10 {
		return nil, errPublisher
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, errPublisher
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errPublisher
	}
	doc, err := io.ReadAll(io.LimitReader(file, (128<<10)+1))
	return doc, err
}

func (p *publisherTrust) installer(root *os.Root, manifest, platform string, raw []byte) error {
	if p == nil {
		return nil
	}
	document, err := readPublisherDocument(root, strings.TrimSuffix(manifest, ".json")+".v2.json")
	if err != nil {
		return errPublisher
	}
	digest := sha512.Sum384(raw)
	return p.verifyBytes("installer", platform, digest[:], document)
}
