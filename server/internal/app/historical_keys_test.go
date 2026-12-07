package app

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func historicalKeyFile(t *testing.T, wire []byte) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "synthetic-history-keys.json")
	if err := os.WriteFile(file, wire, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HISTORICAL_ENCRYPTION_KEYS_FILE", file)
}

func TestHistoricalKeysDedicatedFileRotationPreservesOldCiphertextAndClearsRoots(t *testing.T) {
	oldID, newID := strings.Repeat("2", 32), strings.Repeat("9", 32)
	first := []byte(`{"active":"` + oldID + `","keys":{"` + oldID + `":"` + strings.Repeat("47", 32) + `"}}`)
	historicalKeyFile(t, first)
	ring, err := loadHistoricalKeyRing(bytes.Repeat([]byte{99}, 32))
	if err != nil {
		t.Fatal(err)
	}
	root := ring.keys[oldID]
	now := time.Now().UTC()
	scope := historicalArtifactContext{Version: 1, Organization: historicalTestID(1), Actor: historicalTestID(2), Job: historicalTestID(3), KeyID: oldID, Purpose: "request", Authority: strings.Repeat("3", 64), ExpiresMicros: now.Add(time.Hour).UnixMicro()}
	cipher, err := ring.seal(now, scope, []byte("synthetic request"))
	if err != nil {
		t.Fatal(err)
	}
	next := map[string]any{"active": newID, "keys": map[string]string{oldID: strings.Repeat("47", 32), newID: strings.Repeat("48", 32)}}
	wire, _ := json.MarshalIndent(next, "", "  ")
	historicalKeyFile(t, wire)
	rotated, err := loadHistoricalKeyRing()
	if err != nil {
		t.Fatal(err)
	}
	defer rotated.close()
	plain, err := rotated.open(now, scope, cipher)
	if err != nil || string(plain) != "synthetic request" {
		t.Fatal("rotation lost the earlier ciphertext", err)
	}
	clear(plain)
	if _, err = rotated.seal(now, scope, []byte("synthetic request")); err == nil {
		t.Fatal("new ciphertext used an inactive root")
	}
	ring.close()
	if !bytes.Equal(root, make([]byte, 32)) || ring.active != "" || len(ring.keys) != 0 {
		t.Fatal("close retained owned key arrays")
	}
	if _, err = ring.open(now, scope, cipher); err == nil {
		t.Fatal("closed key ring decrypted")
	}
	rotated.close()
	rotated.close()
}

func TestHistoricalKeysRejectMissingAmbiguousMalformedAndSharedRoots(t *testing.T) {
	t.Setenv("HISTORICAL_ENCRYPTION_KEYS_FILE", "")
	t.Setenv("CONTENT_KEYS", "synthetic-unused")
	t.Setenv("SESSION_KEY", "synthetic-unused")
	t.Setenv("RECOVERY_JOURNAL_ENCRYPTION_KEYS_FILE", "synthetic-unused")
	if ring, err := loadHistoricalKeyRing(); err == nil || ring != nil {
		t.Fatal("history keys fell back to another purpose")
	}
	id := strings.Repeat("2", 32)
	key := strings.Repeat("47", 32)
	valid := []byte(`{"active":"` + id + `","keys":{"` + id + `":"` + key + `"}}`)
	cases := [][]byte{
		[]byte(`null`), []byte(`[]`), []byte(`{"active":null,"keys":{}}`),
		[]byte(`{"active":"` + id + `","keys":{}}`),
		[]byte(`{"active":"` + strings.Repeat("9", 32) + `","keys":{"` + id + `":"` + key + `"}}`),
		[]byte(`{"active":"` + id + `","keys":{"` + id + `":"` + key + `","` + id + `":"` + key + `"}}`),
		[]byte(`{"active":"` + id + `","keys":{"` + id + `":"` + key + `","` + strings.Repeat("9", 32) + `":"` + key + `"}}`),
		bytes.Replace(valid, []byte(`"active":`), []byte(`"ACTIVE":`), 1),
		bytes.Replace(valid, []byte(key), []byte(strings.Repeat("GG", 32)), 1),
		bytes.Replace(valid, []byte(`"keys":`), []byte(`"sql":"SELECT 1","keys":`), 1),
		append(bytes.Clone(valid), valid...), bytes.Repeat([]byte{'x'}, 8193),
	}
	for i, wire := range cases {
		historicalKeyFile(t, wire)
		if ring, err := loadHistoricalKeyRing(); err == nil || ring != nil {
			t.Fatal("invalid history key file was accepted", i, err)
		}
	}
	historicalKeyFile(t, valid)
	if ring, err := loadHistoricalKeyRing(bytes.Repeat([]byte{71}, 32)); err == nil || ring != nil {
		t.Fatal("history reused an unrelated configured root", err)
	}
	t.Setenv("HISTORICAL_ENCRYPTION_KEYS_FILE", t.TempDir())
	if ring, err := loadHistoricalKeyRing(); err == nil || ring != nil {
		t.Fatal("nonregular key file accepted")
	}
}

func TestHistoricalKeysExactRingCeilingAndUnavailableRetiredRootFailClosed(t *testing.T) {
	encoded := map[string]string{}
	for n := 1; n <= historicalKeyLimit; n++ {
		encoded[fmt.Sprintf("%032x", n)] = hex.EncodeToString(bytes.Repeat([]byte{byte(n)}, 32))
	}
	active := fmt.Sprintf("%032x", 1)
	wire, _ := json.Marshal(map[string]any{"active": active, "keys": encoded})
	historicalKeyFile(t, wire)
	ring, err := loadHistoricalKeyRing()
	if err != nil || len(ring.keys) != historicalKeyLimit {
		t.Fatal("exact ring ceiling refused", err)
	}
	defer ring.close()
	now := time.Now().UTC()
	scope := historicalArtifactContext{Version: 1, Organization: historicalTestID(1), Actor: historicalTestID(2), Job: historicalTestID(3), KeyID: strings.Repeat("f", 32), Purpose: "request", Authority: strings.Repeat("3", 64), ExpiresMicros: now.Add(time.Hour).UnixMicro()}
	if plain, err := ring.open(now, scope, bytes.Repeat([]byte{42}, 40)); err == nil || plain != nil {
		t.Fatal("unknown root produced plaintext")
	}
	encoded[fmt.Sprintf("%032x", historicalKeyLimit+1)] = strings.Repeat("49", 32)
	wire, _ = json.Marshal(map[string]any{"active": active, "keys": encoded})
	historicalKeyFile(t, wire)
	if ring, err := loadHistoricalKeyRing(); err == nil || ring != nil {
		t.Fatal("oversized ring was accepted")
	}
}

func TestHistoricalKeysConcurrentUseAndCloseNeverReturnsWrongPlaintext(t *testing.T) {
	id := strings.Repeat("2", 32)
	historicalKeyFile(t, []byte(`{"active":"`+id+`","keys":{"`+id+`":"`+strings.Repeat("47", 32)+`"}}`))
	ring, err := loadHistoricalKeyRing()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	scope := historicalArtifactContext{Version: 1, Organization: historicalTestID(1), Actor: historicalTestID(2), Job: historicalTestID(3), KeyID: id, Purpose: "request", Authority: strings.Repeat("3", 64), ExpiresMicros: now.Add(time.Hour).UnixMicro()}
	started := make(chan struct{}, 8)
	run := make(chan struct{})
	results := make(chan error, 8)
	var workers sync.WaitGroup
	for range 8 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			_, err := ring.seal(now, scope, []byte("synthetic concurrent request"))
			started <- struct{}{}
			if err != nil {
				results <- err
				return
			}
			<-run
			for range 32 {
				ciphertext, err := ring.seal(now, scope, []byte("synthetic concurrent request"))
				if errors.Is(err, errHistoricalArtifactEvidence) {
					continue
				}
				if err != nil {
					results <- err
					return
				}
				plain, err := ring.open(now, scope, ciphertext)
				if errors.Is(err, errHistoricalArtifactEvidence) {
					continue
				}
				if err != nil || string(plain) != "synthetic concurrent request" {
					clear(plain)
					results <- fmt.Errorf("concurrent key use changed plaintext: %w", err)
					return
				}
				clear(plain)
			}
			results <- nil
		}()
	}
	for range 8 {
		<-started
	}
	close(run)
	ring.close()
	workers.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if ring.currentKeyID() != "" {
		t.Fatal("closed ring retained an active identifier")
	}
}
