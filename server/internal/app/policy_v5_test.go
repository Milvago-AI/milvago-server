package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"testing"
	"time"
)

func TestPolicyAttestationBindsDigestAndDevice(t *testing.T) {
	public, online, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	b := &policyBundle{
		document: json.RawMessage(`["synthetic"]`), digest: "synthetic-digest",
		org: "org-a", revision: 17, keyset: "keys", online: online, ml: ml,
	}
	now := time.Unix(1000, 0)
	first, err := b.attest("device-a", "", now)
	if err != nil || !bytes.Equal(first.Document, b.document) {
		t.Fatal("document omitted on first use")
	}
	cached, err := b.attest("device-a", b.digest, now.Add(time.Second))
	if err != nil || cached.Document != nil || bytes.Equal(cached.Proof, first.Proof) {
		t.Fatal("cache refresh did not produce only a new proof")
	}
	var fields [3][]byte
	if err := json.Unmarshal(cached.Proof, &fields); err != nil {
		t.Fatal(err)
	}
	expected, err := policyBody("freshness", b.org, b.keyset, b.revision, []byte(`["device-a","synthetic-digest",1001,1901]`))
	if err != nil || !bytes.Equal(expected, fields[0]) || !ed25519.Verify(public, expected, fields[1]) ||
		mldsa.Verify(ml.PublicKey(), expected, fields[2], &mldsa.Options{}) != nil {
		t.Fatal("incorrect attestation signatures or subject")
	}
}

func TestBundleRejectsInvalidSecondSignature(t *testing.T) {
	durable, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, online, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	config := []byte(`{"version":5}`)
	body, err := policyBody("policy", "org", "set", 1, config)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policyEnvelope(body, ed25519.Sign(private, body), make([]byte, 29792))
	if err != nil {
		t.Fatal(err)
	}
	called := 0
	reject := func(raw, signature []byte) bool {
		called++
		return false
	}
	for _, org := range []string{"org", "other"} {
		if _, _, err := validateBundle(org, "set", 1, config, doc, durable, reject, online, ml); err == nil {
			t.Fatal("accepted invalid bundle")
		}
	}
	if called != 1 {
		t.Fatal("unexpected verification order")
	}
}
