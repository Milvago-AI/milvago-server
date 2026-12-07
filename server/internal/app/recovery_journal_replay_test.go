package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// This target models atomic commits for controller fault tests. It is not a
// PostgreSQL application adapter and does not qualify physical backup recovery.
type recoveryJournalReplayTestTarget struct {
	cursor       recoveryJournalReplayCursor
	ready        bool
	identity     bool
	failSequence uint64
	failIdentity bool
	commits      map[uint64]string
	onIdentity   func() error
}

func (target *recoveryJournalReplayTestTarget) beginRecovery(context.Context) (recoveryJournalReplayCursor, error) {
	target.ready, target.identity = false, false
	return target.cursor, nil
}

func (target *recoveryJournalReplayTestTarget) applyRecovery(_ context.Context, expected recoveryJournalReplayCursor, record recoveryJournalRecord, hash string, fact recoveryJournalFact) error {
	if target.ready || target.cursor != expected || record.Sequence != expected.Sequence+1 || record.Previous != expected.Hash || !fact.valid(record.Envelope.Kind) {
		return errRecoveryJournalEvidence
	}
	if record.Sequence == target.failSequence {
		return errors.New("synthetic interrupted atomic fact commit")
	}
	if _, duplicate := target.commits[record.Sequence]; duplicate {
		return errors.New("synthetic fact applied twice")
	}
	target.commits[record.Sequence] = record.Envelope.EventID
	target.cursor = recoveryJournalReplayCursor{Sequence: record.Sequence, Hash: hash}
	return nil
}

func (target *recoveryJournalReplayTestTarget) reconcileCurrentIdentity(context.Context) error {
	if target.failIdentity {
		return errors.New("synthetic current identity authority unavailable")
	}
	if target.onIdentity != nil {
		if err := target.onIdentity(); err != nil {
			return err
		}
	}
	target.identity = true
	return nil
}

func (target *recoveryJournalReplayTestTarget) finishRecovery(ctx context.Context, expected recoveryJournalReplayCursor, head recoveryJournalHead) error {
	if ctx.Err() != nil || !target.identity || target.cursor != expected || head.Sequence != expected.Sequence || head.Hash != expected.Hash || time.Now().Unix() >= head.Expires {
		return errRecoveryJournalEvidence
	}
	target.ready = true
	return nil
}

func recoveryJournalReplayFixture(t *testing.T, count int) (*recoveryJournalReplay, *recoveryJournalStorageFixture, *recoveryJournalReplayTestTarget) {
	t.Helper()
	f := newRecoveryJournalStorageFixture(t)
	for n := 1; n <= count; n++ {
		if _, err := f.store.append(context.Background(), recoveryJournalReplayTestEvent(t, f, n)); err != nil {
			t.Fatal(err)
		}
	}
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, f.store, tlsFixture)
	client, err := newRecoveryJournalClient(service.URL, f.store.instance, f.store.signingKey, f.store.publicKeys, tlsFixture.client, tlsFixture.roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.http.CloseIdleConnections)
	target := &recoveryJournalReplayTestTarget{cursor: recoveryJournalReplayCursor{Hash: recoveryJournalRootHash}, ready: true, commits: make(map[uint64]string)}
	replay := &recoveryJournalReplay{source: client, target: target, instance: f.store.instance, signingKey: f.store.signingKey,
		publicKeys: f.store.publicKeys, decryptionKeys: map[string][]byte{strings.Repeat("3", 32): f.master}}
	return replay, f, target
}

func recoveryJournalReplayTestEvent(t *testing.T, f *recoveryJournalStorageFixture, number int) recoveryJournalEnvelope {
	t.Helper()
	event := recoveryJournalTestEvent()
	event.EventID = fmt.Sprintf("%032x", number)
	sealed, err := sealRecoveryJournalFact(f.master, event, recoveryJournalFact{Version: 1, Organization: "11111111-1111-4111-8111-111111111111", TargetType: "subject", Target: "22222222-2222-4222-8222-222222222222"})
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func TestRecoveryJournalReplayBoundedInterruptedCommitsResumeBeforeOpeningGate(t *testing.T) {
	replay, _, target := recoveryJournalReplayFixture(t, 35)
	ctx := context.Background()
	pass, err := replay.batch(ctx, 1)
	if err != nil || pass.Applied != 16 || pass.Ready || target.ready || pass.Cursor.Sequence != 16 || target.identity {
		t.Fatal("bounded recovery opened traffic or overran its page", pass, err)
	}
	target.failSequence = 18
	pass, err = replay.batch(ctx, 1)
	if err == nil || pass.Applied != 1 || pass.Cursor.Sequence != 17 || target.cursor.Sequence != 17 || target.ready || len(target.commits) != 17 {
		t.Fatal("failed fact commit advanced the durable recovery checkpoint", pass, err)
	}
	target.failSequence = 0
	pass, err = replay.batch(ctx, 1)
	if err != nil || pass.Applied != 16 || pass.Cursor.Sequence != 33 || pass.Ready || target.ready {
		t.Fatal("recovery did not resume the exact committed predecessor", pass, err)
	}
	target.failIdentity = true
	pass, err = replay.batch(ctx, 1)
	if err == nil || pass.Applied != 2 || pass.Cursor.Sequence != 35 || pass.Ready || target.ready || len(target.commits) != 35 {
		t.Fatal("recovery ignored unavailable current identity authority", pass, err)
	}
	target.failIdentity = false
	pass, err = replay.batch(ctx, 1)
	if err != nil || pass.Applied != 0 || !pass.Ready || !target.ready || !target.identity || len(target.commits) != 35 {
		t.Fatal("completed exact recovery did not open its verified gate", pass, err)
	}
}

func TestRecoveryJournalReplayNewFactDuringIdentityReconciliationKeepsGateClosed(t *testing.T) {
	replay, f, target := recoveryJournalReplayFixture(t, 1)
	target.onIdentity = func() error {
		_, err := f.store.append(context.Background(), recoveryJournalReplayTestEvent(t, f, 2))
		return err
	}
	pass, err := replay.batch(context.Background(), 1)
	if err != nil || pass.Applied != 1 || pass.Ready || target.ready || target.cursor.Sequence != 1 {
		t.Fatal("new restrictive fact was hidden by an earlier head", pass, err)
	}
	target.onIdentity = nil
	pass, err = replay.batch(context.Background(), 1)
	if err != nil || pass.Applied != 1 || !pass.Ready || !target.ready || target.cursor.Sequence != 2 {
		t.Fatal("new restrictive fact did not replay before the final gate", pass, err)
	}
}

func TestRecoveryJournalReplayMissingKeyAndAuthorityCannotAdvanceOrOpenGate(t *testing.T) {
	replay, _, target := recoveryJournalReplayFixture(t, 1)
	replay.decryptionKeys = map[string][]byte{strings.Repeat("9", 32): make([]byte, 32)}
	pass, err := replay.batch(context.Background(), 1)
	if err == nil || pass.Applied != 0 || target.cursor.Sequence != 0 || target.ready || len(target.commits) != 0 {
		t.Fatal("missing historical decryption key advanced recovery", pass, err)
	}
	// A cryptographically valid cursor ahead of authority is still a rollback.
	target.cursor = recoveryJournalReplayCursor{Sequence: 2, Hash: strings.Repeat("7", 64)}
	pass, err = replay.batch(context.Background(), 1)
	if err == nil || pass.Applied != 0 || target.ready {
		t.Fatal("external authority rollback opened restored traffic", pass, err)
	}
}

func TestRecoveryJournalReplayInvalidConfigurationClosesGateBeforeNetwork(t *testing.T) {
	target := &recoveryJournalReplayTestTarget{cursor: recoveryJournalReplayCursor{Hash: recoveryJournalRootHash}, ready: true}
	replay := &recoveryJournalReplay{target: target}
	if _, err := replay.batch(context.Background(), 1); err == nil || target.ready {
		t.Fatal("missing replay configuration left a previously open gate usable", err)
	}
}

func TestRecoveryJournalReplayAuthenticatedMalformedFactLeavesCheckpointAndGateClosed(t *testing.T) {
	replay, f, target := recoveryJournalReplayFixture(t, 0)
	if _, err := f.store.append(context.Background(), f.event(t, strings.Repeat("2", 32))); err != nil {
		t.Fatal(err)
	}
	pass, err := replay.batch(context.Background(), 1)
	if err == nil || pass.Applied != 0 || target.cursor.Sequence != 0 || target.ready || len(target.commits) != 0 {
		t.Fatal("signed encrypted malformed fact advanced its application checkpoint", pass, err)
	}
}

func TestRecoveryJournalReplayTraversesThirtySixIndependentKeyRotations(t *testing.T) {
	journal := newRecoveryJournalStorageFixture(t)
	ctx := context.Background()
	keys := make(map[string][]byte)
	for n := 1; n <= 36; n++ {
		signingID := fmt.Sprintf("%032x", 2000+n)
		journal.store.privateKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(n + 80)}, ed25519.SeedSize))
		journal.store.signingKey = signingID
		journal.store.publicKeys[signingID] = journal.store.privateKey.Public().(ed25519.PublicKey)
		encryptionID := fmt.Sprintf("%032x", 1000+n)
		keys[encryptionID] = bytes.Repeat([]byte{byte(n + 120)}, 32)
		event := recoveryJournalTestEvent()
		event.EventID, event.KeyID = fmt.Sprintf("%032x", n), encryptionID
		sealed, err := sealRecoveryJournalFact(keys[encryptionID], event, recoveryJournalFact{Version: 1,
			Organization: "11111111-1111-4111-8111-111111111111", TargetType: "subject", Target: "22222222-2222-4222-8222-222222222222"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := journal.store.append(ctx, sealed); err != nil {
			t.Fatal("rotation depth prevented appending or verifying the predecessor", n, err)
		}
	}
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, journal.store, tlsFixture)
	client, err := newRecoveryJournalClient(service.URL, journal.store.instance, journal.store.signingKey, journal.store.publicKeys, tlsFixture.client, tlsFixture.roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.http.CloseIdleConnections)
	target := &recoveryJournalReplayTestTarget{cursor: recoveryJournalReplayCursor{Hash: recoveryJournalRootHash}, ready: true, commits: make(map[uint64]string)}
	replay := &recoveryJournalReplay{source: client, target: target, instance: journal.store.instance, signingKey: journal.store.signingKey,
		publicKeys: journal.store.publicKeys, decryptionKeys: keys}
	pass, err := replay.batch(ctx, 3)
	if err != nil || !pass.Ready || !target.ready || pass.Applied != 36 || len(target.commits) != 36 || target.cursor.Sequence != 36 {
		t.Fatal("historical signature/encryption rotations prevented complete bounded replay", pass, err)
	}
}
