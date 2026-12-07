package app

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func historicalArtifactFixture() (time.Time, []byte, historicalArtifactContext) {
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	return now, bytes.Repeat([]byte{37}, 32), historicalArtifactContext{
		Version: 1, Organization: "11111111-1111-4111-8111-111111111111", Actor: "22222222-2222-4222-8222-222222222222",
		Job: "33333333-3333-4333-8333-333333333333", KeyID: strings.Repeat("4", 32),
		Purpose: "result", Index: 3, Authority: strings.Repeat("5", 64), ExpiresMicros: now.Add(historicalArtifactLifetime).UnixMicro(),
	}
}

func TestHistoricalArtifactEncryptedRoundTripUsesFreshNoncesAndIndependentKeys(t *testing.T) {
	now, master, scope := historicalArtifactFixture()
	input := []byte(`{"items":[{"provider":"synthetic.example","count":8192}]}`)
	first, err := sealHistoricalArtifact(now, master, scope, input)
	if err != nil {
		t.Fatal(err)
	}
	second, err := sealHistoricalArtifact(now, master, scope, input)
	if err != nil || bytes.Equal(first, second) || bytes.Contains(first, input) {
		t.Fatal("artifact was deterministic or exposed plaintext", err)
	}
	for _, ciphertext := range [][]byte{first, second} {
		plain, err := openHistoricalArtifact(now.Add(time.Hour), master, scope, ciphertext)
		if err != nil || !bytes.Equal(plain, input) {
			t.Fatal("encrypted result changed", err)
		}
		clear(plain)
	}
	if plain, err := openHistoricalArtifact(now, bytes.Repeat([]byte{38}, 32), scope, first); err == nil || plain != nil {
		t.Fatal("another history key opened the artifact")
	}
	rotated := scope
	rotated.KeyID = strings.Repeat("6", 32)
	if plain, err := openHistoricalArtifact(now, master, rotated, first); err == nil || plain != nil {
		t.Fatal("key version relabeling opened an old artifact")
	}
}

func TestHistoricalArtifactAllAuthorityDimensionsAndCiphertextAreAuthenticated(t *testing.T) {
	now, master, scope := historicalArtifactFixture()
	ciphertext, err := sealHistoricalArtifact(now, master, scope, []byte("synthetic private historical result"))
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*historicalArtifactContext){
		func(c *historicalArtifactContext) { c.Organization = "99999999-9999-4999-8999-999999999999" },
		func(c *historicalArtifactContext) { c.Actor = "99999999-9999-4999-8999-999999999999" },
		func(c *historicalArtifactContext) { c.Job = "99999999-9999-4999-8999-999999999999" },
		func(c *historicalArtifactContext) { c.Authority = strings.Repeat("9", 64) },
		func(c *historicalArtifactContext) { c.Purpose = "cursor" },
		func(c *historicalArtifactContext) { c.Index++ },
		func(c *historicalArtifactContext) { c.ExpiresMicros-- },
	} {
		changed := scope
		change(&changed)
		if plain, err := openHistoricalArtifact(now, master, changed, ciphertext); err == nil || plain != nil {
			t.Fatal("artifact crossed its bound authority context")
		}
	}
	for i := range ciphertext {
		changed := bytes.Clone(ciphertext)
		changed[i] ^= 1
		if plain, err := openHistoricalArtifact(now, master, scope, changed); err == nil || plain != nil {
			t.Fatal("modified nonce, ciphertext or tag was accepted", i)
		}
	}
}

func TestHistoricalArtifactExpiryAndUntrustedScopeCannotRenewOrDecrypt(t *testing.T) {
	now, master, scope := historicalArtifactFixture()
	ciphertext, err := sealHistoricalArtifact(now, master, scope, []byte("synthetic result"))
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{now.Add(historicalArtifactLifetime), now.Add(historicalArtifactLifetime + time.Microsecond), now.Add(-time.Microsecond)} {
		if plain, err := openHistoricalArtifact(at, master, scope, ciphertext); err == nil || plain != nil {
			t.Fatal("expired artifact or invalid lifetime was accepted", at)
		}
	}
	for _, change := range []func(*historicalArtifactContext){
		func(c *historicalArtifactContext) { c.Version = 2 }, func(c *historicalArtifactContext) { c.Organization = "../synthetic" },
		func(c *historicalArtifactContext) { c.Actor = "" }, func(c *historicalArtifactContext) { c.Job = strings.ToUpper("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa") },
		func(c *historicalArtifactContext) { c.Purpose = "image" }, func(c *historicalArtifactContext) { c.KeyID = "not-a-key" },
		func(c *historicalArtifactContext) { c.Authority = "" }, func(c *historicalArtifactContext) { c.Index = 65536 },
		func(c *historicalArtifactContext) { c.ExpiresMicros = 0 }, func(c *historicalArtifactContext) { c.ExpiresMicros = now.Add(25 * time.Hour).UnixMicro() },
		func(c *historicalArtifactContext) { c.Purpose = "request"; c.Index = 1 },
	} {
		changed := scope
		change(&changed)
		if sealed, err := sealHistoricalArtifact(now, master, changed, []byte("synthetic")); err == nil || sealed != nil {
			t.Fatal("malformed artifact scope was sealed")
		}
		if plain, err := openHistoricalArtifact(now, master, changed, ciphertext); err == nil || plain != nil {
			t.Fatal("malformed artifact scope opened a result")
		}
	}
}

func TestHistoricalArtifactPurposeByteLimitsAndTruncatedInputsAreBounded(t *testing.T) {
	now, master, scope := historicalArtifactFixture()
	for _, spec := range []struct {
		purpose string
		limit   int
	}{{"request", historicalRequestLimit}, {"cursor", 8 * 1024}, {"result", 1024 * 1024}} {
		scope.Purpose = spec.purpose
		scope.Index = 0
		input := bytes.Repeat([]byte{7}, spec.limit)
		sealed, err := sealHistoricalArtifact(now, master, scope, input)
		if err != nil || len(sealed) != spec.limit+28 {
			t.Fatal("exact permitted artifact limit failed", spec.purpose, err)
		}
		plain, err := openHistoricalArtifact(now, master, scope, sealed)
		if err != nil || !bytes.Equal(plain, input) {
			t.Fatal("permitted artifact changed", spec.purpose, err)
		}
		clear(plain)
		if sealed, err := sealHistoricalArtifact(now, master, scope, append(input, 8)); err == nil || sealed != nil {
			t.Fatal("oversized artifact sealed", spec.purpose)
		}
		if plain, err := openHistoricalArtifact(now, master, scope, append(sealed, 8)); err == nil || plain != nil {
			t.Fatal("oversized ciphertext opened", spec.purpose)
		}
	}
	for length := 0; length < 29; length++ {
		if plain, err := openHistoricalArtifact(now, master, scope, make([]byte, length)); err == nil || plain != nil {
			t.Fatal("truncated artifact was accepted", length)
		}
	}
	for _, key := range [][]byte{nil, make([]byte, 31), make([]byte, 33)} {
		if sealed, err := sealHistoricalArtifact(now, key, scope, []byte("synthetic")); err == nil || sealed != nil {
			t.Fatal("invalid history key was accepted")
		}
	}
}
