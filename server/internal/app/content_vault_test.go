package app

import (
	"bytes"
	"strings"
	"testing"
)

func TestVaultIsolationRotationAndLegacyRead(t *testing.T) {
	root := bytes.Repeat([]byte{7}, 32)
	legacy := Config{ContentKeys: map[int][]byte{1: bytes.Repeat([]byte{9}, 32)}, ContentVersion: 1}
	a := &App{config: legacy}
	plain := []byte("synthetic event")
	old, err := a.sealShadow("first", "event:1", plain)
	if err != nil {
		t.Fatal(err)
	}
	mint := func(org string, n uint32) wrappedContentKey {
		k, err := mintContentKey(root, org, n)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	first, second, rotated := mint("first", 1), mint("second", 1), mint("first", 2)
	for _, bad := range [][]wrappedContentKey{
		nil, {first, first}, {{"second", 1, first.Wrapped}}, {{"first", 2, first.Wrapped}}, {{"first", 1, first.Wrapped[:10]}},
	} {
		if _, err := loadContentVault(root, bad); err == nil {
			t.Fatal("invalid key record accepted")
		}
	}
	load := func(keys ...wrappedContentKey) {
		t.Helper()
		v, err := loadContentVault(root, keys)
		if err != nil {
			t.Fatal(err)
		}
		a.config.vault = v
	}
	load(first, second)
	value, err := a.sealShadow("first", "event:1", plain)
	if err != nil || !strings.HasPrefix(value, "mv3.1.") {
		t.Fatal("v3 write failed")
	}
	if _, err = a.sealShadow("unknown", "event:1", plain); err == nil {
		t.Fatal("missing tenant fell back to old roots")
	}
	load(rotated, first, second)
	next, err := a.sealShadow("first", "event:1", plain)
	if err != nil || !strings.HasPrefix(next, "mv3.2.") {
		t.Fatal("rotation failed")
	}
	for _, encoded := range []string{old, value, next} {
		if result, err := a.openShadow("first", "event:1", encoded); err != nil || !bytes.Equal(result, plain) {
			t.Fatal("missing history")
		}
	}
	for _, bad := range [][3]string{
		{"second", "event:1", value}, {"first", "event:2", value},
		{"first", "event:1", strings.Replace(value, ".1.", ".2.", 1)},
		{"first", "event:1", strings.Replace(value, ".1.", ".01.", 1)},
		{"first", "event:1", value + "\n"},
	} {
		if _, err := a.openShadow(bad[0], bad[1], bad[2]); err == nil {
			t.Fatal("invalid ciphertext accepted")
		}
	}
	a.config.vault = nil
	if _, err := a.openShadow("first", "event:1", next); err == nil {
		t.Fatal("v3 read without vault")
	}
}

func TestResealRetainedEvent(t *testing.T) {
	a := &App{config: Config{ContentKeys: map[int][]byte{1: bytes.Repeat([]byte{9}, 32)}, ContentVersion: 1}}
	old, err := a.sealShadow("first", "event:device:event", []byte("synthetic event"))
	if err != nil {
		t.Fatal(err)
	}
	root := bytes.Repeat([]byte{17}, 32)
	key, err := mintContentKey(root, "first", 1)
	if err != nil {
		t.Fatal(err)
	}
	a.config.vault, err = loadContentVault(root, []wrappedContentKey{key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.config.vault.rewrap(a, "first", "event:another-device:event", old); err == nil {
		t.Fatal("event moved between devices")
	}
	next, err := a.config.vault.rewrap(a, "first", "event:device:event", old)
	if err != nil {
		t.Fatal(err)
	}
	a.config.ContentKeys = nil
	plain, err := a.openShadow("first", "event:device:event", string(next))
	if err != nil || string(plain) != "synthetic event" {
		t.Fatal("migrated value unavailable")
	}
}
