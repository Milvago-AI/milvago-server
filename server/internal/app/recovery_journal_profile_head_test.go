package app

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestRecoveryJournalProfileAtHeadCannotNameAnotherHash(t *testing.T) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{17}, ed25519.SeedSize))
	signing, instance, challenge := strings.Repeat("4", 32), strings.Repeat("1", 32), strings.Repeat("b", 64)
	hash, other := strings.Repeat("a", 64), strings.Repeat("c", 64)
	now := time.Now()
	t.Run("signer", func(t *testing.T) {
		if _, err := signRecoveryJournalHeadWithProfile(private, signing, instance, 5, hash, challenge, now,
			recoveryJournalReplayCursor{Sequence: 5, Hash: other}); err == nil {
			t.Fatal("signer authenticated two different hashes at the same journal position")
		}
	})
	t.Run("verifier", func(t *testing.T) {
		head, err := signRecoveryJournalHead(private, signing, instance, 5, hash, challenge, now)
		if err != nil {
			t.Fatal(err)
		}
		head.ProfileSequence, head.ProfileHash, head.Signature = 5, other, nil
		message, _ := json.Marshal(head)
		head.Signature = ed25519.Sign(private, append([]byte("milvago/recovery/head/v1\x00"), message...))
		if err := verifyRecoveryJournalHead(private.Public().(ed25519.PublicKey), signing, instance, challenge, 0, recoveryJournalRootHash, head, now); err == nil {
			t.Fatal("a valid signature hid inconsistent hashes at the same journal position")
		}
	})
	head, err := signRecoveryJournalHeadWithProfile(private, signing, instance, 5, hash, challenge, now,
		recoveryJournalReplayCursor{Sequence: 5, Hash: hash})
	if err != nil || verifyRecoveryJournalHead(private.Public().(ed25519.PublicKey), signing, instance, challenge, 0, recoveryJournalRootHash, head, now) != nil {
		t.Fatal("matching profile and head could not be authenticated", err)
	}
}
