package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
)

func TestPublisherProof(t *testing.T) {
	k, err := newPolicyIssuer("synthetic", "keys1", bytes.Repeat([]byte{93}, 32))
	if err != nil {
		t.Fatal(err)
	}
	pq := k.slh.PublicKey()
	raw, err := pq.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	pin := "q1:2:" + base64.StdEncoding.EncodeToString(k.durable.Public().(ed25519.PublicKey)) + ":" + base64.StdEncoding.EncodeToString(raw)
	p, err := parsePublisher(pin)
	if err != nil {
		t.Fatal(err)
	}
	env := signedEnvelope{"YQ==", base64.StdEncoding.EncodeToString(ed25519.Sign(k.online, []byte("a")))}
	encoded, _ := json.Marshal([2]string{env.Payload, env.Signature})
	body, _ := json.Marshal([8]string{"milvago/v2", "release", Edition, "publisher", "linux", "2", "q1", base64.StdEncoding.EncodeToString(encoded)})
	sig, err := slhdsa.SignDeterministic(&k.slh, slhdsa.NewMessage(body), nil)
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := policyEnvelope(body, ed25519.Sign(k.durable, body), sig)
	if p.verify("release", "linux", env, doc) != nil {
		t.Fatal("valid document refused")
	}
	if p.verify("release", "macos", env, doc) == nil || p.verify("anchor", "linux", env, doc) == nil {
		t.Fatal("context mismatch accepted")
	}
	for _, index := range []int{1, len(doc) / 2, len(doc) - 3} {
		bad := bytes.Clone(doc)
		bad[index] ^= 1
		if p.verify("release", "linux", env, bad) == nil {
			t.Fatal("tampered proof accepted")
		}
	}
	env.Payload = "Yg=="
	if p.verify("release", "linux", env, doc) == nil {
		t.Fatal("different release accepted")
	}

	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	manifest := []byte("{\"version\":1}")
	digest := sha512.Sum384(manifest)
	body, _ = json.Marshal([8]string{"milvago/v2", "installer", Edition, "publisher", "linux", "2", "q1", base64.StdEncoding.EncodeToString(digest[:])})
	sig, err = slhdsa.SignDeterministic(&k.slh, slhdsa.NewMessage(body), nil)
	if err != nil {
		t.Fatal(err)
	}
	doc, err = policyEnvelope(body, ed25519.Sign(k.durable, body), sig)
	if err != nil {
		t.Fatal(err)
	}
	if p.installer(root, "package.json", "linux", manifest) == nil {
		t.Fatal("missing proof accepted")
	}
	if err := root.WriteFile("package.v2.json", doc, 0600); err != nil {
		t.Fatal(err)
	}
	if err := p.installer(root, "package.json", "linux", manifest); err != nil {
		t.Fatal(err)
	}
	if p.installer(root, "package.json", "macos", manifest) == nil || p.installer(root, "package.json", "linux", append(manifest, ' ')) == nil {
		t.Fatal("different installer accepted")
	}
	if err := root.WriteFile("package.v2.json", append(doc, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	if p.installer(root, "package.json", "linux", manifest) == nil {
		t.Fatal("noncanonical proof accepted")
	}
}
