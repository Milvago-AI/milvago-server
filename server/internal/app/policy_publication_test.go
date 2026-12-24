package app

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestPolicyPublication(t *testing.T) {
	seed := make([]byte, 32)
	rand.Read(seed)
	keys, err := newPolicyIssuer("org-a", "keys1", seed)
	if err != nil {
		t.Fatal(err)
	}
	other, err := newPolicyIssuer("org-b", "keys1", seed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(keys.online, other.online) || bytes.Equal(keys.durable, other.durable) || keys.slh.PublicKey().Equal(other.slh.PublicKey()) || keys.ml.Equal(other.ml) {
		t.Fatal("shared tenant signing material")
	}
	config := []byte(`{"version":5,"revision":7}`)
	bundle, sig, err := keys.prepare(7, config, nil)
	if err != nil {
		t.Fatal(err)
	}
	again, _, err := keys.prepare(7, config, sig)
	if err != nil || !bytes.Equal(again.document, bundle.document) {
		t.Fatal("persisted policy changed")
	}
	if _, _, err := other.prepare(7, config, sig); err == nil {
		t.Fatal("foreign policy accepted")
	}
	if _, _, err := keys.prepare(8, config, sig); err == nil {
		t.Fatal("wrong revision accepted")
	}
	for _, i := range []int{0, 64, len(sig) - 1} {
		bad := bytes.Clone(sig)
		bad[i] ^= 1
		if _, _, err := keys.prepare(7, config, bad); err == nil {
			t.Fatal("tampered signature accepted")
		}
	}
}
