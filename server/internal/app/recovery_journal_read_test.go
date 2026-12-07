package app

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRecoveryJournalReadFreshHeadAndBoundedPagesKeepCapturedChain(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	ctx := context.Background()
	challenge, err := newRecoveryJournalChallenge()
	if err != nil {
		t.Fatal(err)
	}
	empty, err := f.store.head(ctx, challenge)
	if err != nil || empty.Sequence != 0 || empty.Hash != recoveryJournalRootHash {
		t.Fatal("empty journal did not attest its root", err)
	}
	if err := verifyRecoveryJournalHead(f.store.publicKeys[f.store.signingKey], f.store.signingKey, f.store.instance, challenge, 0, recoveryJournalRootHash, empty, time.Now()); err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= 35; n++ {
		if _, err := f.store.append(ctx, f.event(t, fmt.Sprintf("%032x", n))); err != nil {
			t.Fatal(err)
		}
	}
	head, err := f.store.head(ctx, challenge)
	if err != nil || head.Sequence != 35 {
		t.Fatal("journal head omitted a committed append", head.Sequence, err)
	}
	if err := verifyRecoveryJournalHead(f.store.publicKeys[f.store.signingKey], f.store.signingKey, f.store.instance, challenge, 0, recoveryJournalRootHash, head, time.Now()); err != nil {
		t.Fatal(err)
	}
	// A new append cannot extend a page captured against the earlier signed head.
	if _, err := f.store.append(ctx, f.event(t, fmt.Sprintf("%032x", 36))); err != nil {
		t.Fatal(err)
	}
	after, previous := uint64(0), recoveryJournalRootHash
	for _, expected := range []int{16, 16, 3} {
		page, err := f.store.page(ctx, after, previous, head.Sequence, head.Hash)
		if err != nil || len(page) != expected {
			t.Fatal("page lost its bounded captured chain", len(page), expected, err)
		}
		for _, record := range page {
			after++
			previous, err = verifyRecoveryJournalRecord(f.store.publicKeys[record.SigningKey], record.SigningKey, f.store.instance, after, previous, record)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if after != head.Sequence || previous != head.Hash {
		t.Fatal("paged replay did not reach the exact captured head")
	}
	if page, err := f.store.page(ctx, after, previous, head.Sequence, head.Hash); err != nil || len(page) != 0 {
		t.Fatal("completed replay did not terminate", err)
	}
	for _, spec := range []struct {
		after, through uint64
		previous, hash string
	}{
		{0, 35, recoveryJournalRootHash, strings.Repeat("f", 64)},
		{1, 35, strings.Repeat("f", 64), head.Hash},
		{0, 37, recoveryJournalRootHash, head.Hash},
		{36, 35, head.Hash, head.Hash},
		{35, 35, strings.Repeat("f", 64), head.Hash},
	} {
		if page, err := f.store.page(ctx, spec.after, spec.previous, spec.through, spec.hash); err == nil || page != nil {
			t.Fatal("page accepted a gap, fork or impossible checkpoint", spec.after, spec.through, err)
		}
	}
	newChallenge, err := newRecoveryJournalChallenge()
	if err != nil {
		t.Fatal(err)
	}
	current, err := f.store.head(ctx, newChallenge)
	if err != nil || current.Sequence != 36 {
		t.Fatal("current head did not advance after the captured replay", err)
	}
	if err := verifyRecoveryJournalHead(f.store.publicKeys[f.store.signingKey], f.store.signingKey, f.store.instance, newChallenge, after, previous, current, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryJournalReadRejectsMalformedCheckpointsBeforeStorage(t *testing.T) {
	store := &recoveryJournalStore{}
	for _, challenge := range []string{"", recoveryJournalRootHash, strings.Repeat("A", 64), strings.Repeat("1", 65)} {
		if _, err := store.head(context.Background(), challenge); err == nil {
			t.Fatal("malformed challenge reached storage")
		}
	}
	for _, spec := range []struct {
		after, through uint64
		previous, hash string
	}{
		{0, 1, "", strings.Repeat("1", 64)},
		{1, 1, recoveryJournalRootHash, strings.Repeat("1", 64)},
		{0, 0, recoveryJournalRootHash, strings.Repeat("1", 64)},
		{0, ^uint64(0), recoveryJournalRootHash, strings.Repeat("1", 64)},
	} {
		if page, err := store.page(context.Background(), spec.after, spec.previous, spec.through, spec.hash); err == nil || page != nil {
			t.Fatal("malformed page checkpoint reached storage")
		}
	}
}
