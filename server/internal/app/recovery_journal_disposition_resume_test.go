package app

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestRecoveryJournalConditionalDispositionExpiredProofAndReadRetryNeedNoNewDecision(t *testing.T) {
	p, store, creator, journal, fact := conditionalDispositionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	event := stageConditionalDisposition(t, p, creator, strings.Repeat("2", 32), fact, recoveryJournalReplayCursor{Hash: recoveryJournalRootHash})
	if _, err := journal.store.append(ctx, journal.event(t, strings.Repeat("8", 32))); err != nil {
		t.Fatal(err)
	}
	if result, err := requireConditionalDisposition(t, store).resolveConditionalIntent(ctx, event.EventID); err != nil || !result.Rejected {
		t.Fatal(err)
	}
	original, _, evidence := readConditionalDisposition(t, p, store, event.EventID)
	var packet struct {
		Conditional conditionalRejectionTestWire `json:"conditional"`
	}
	if err := decodeRecoveryJournalJSON(evidence, &packet); err != nil {
		t.Fatal(err)
	}
	// No SQL transaction spans the real proof-freshness boundary. This exercises
	// historical recovery, rather than accidentally reusing a still-fresh response.
	remaining := time.Until(time.Unix(packet.Conditional.Expires, 0).Add(20 * time.Millisecond))
	if remaining > 6*time.Second {
		t.Fatal("unexpected proof lifetime")
	}
	if remaining > 0 {
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	proofWire, _ := json.Marshal(packet.Conditional)
	var proof recoveryJournalConditionalRejection
	if err := decodeRecoveryJournalJSON(proofWire, &proof); err != nil {
		t.Fatal(err)
	}
	if err := verifyRecoveryJournalConditionalRejection(store.client.publicKeys[proof.SigningKey], proof.SigningKey, store.instance, proof.Challenge, event, proof, time.Now()); err == nil {
		t.Fatal("fixture did not cross the network freshness deadline")
	}
	offline := &dispositionOffline{}
	clientCopy := *store.client
	httpCopy := *store.client.http
	httpCopy.Transport = offline
	clientCopy.http = &httpCopy
	restarted := *store
	restarted.client = &clientCopy
	if result, err := requireConditionalDisposition(t, &restarted).resolveConditionalIntent(ctx, event.EventID); err != nil || !result.Rejected || result.Saved || result.Record.Sequence != 0 {
		t.Fatal("expired stored proof needed a new decision", err)
	}
	ownerConfig := p.admin.Config()
	ownerConfig.MaxConns = 1
	ownerTrace := &conditionalDecisionCancel{operation: "wal"}
	ownerConfig.ConnConfig.Tracer = ownerTrace
	ownerPool, err := pgxpool.NewWithConfig(ctx, ownerConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ownerPool.Close)
	fault := restarted
	fault.pool = ownerPool
	if result, err := requireConditionalDisposition(t, &fault).resolveConditionalIntent(ctx, event.EventID); err == nil || result.Rejected || result.Saved || result.Record.Sequence != 0 {
		t.Fatal("read-only owner retry acknowledged an unconfirmed disposition")
	}
	if ownerTrace.calls.Load() != 1 {
		t.Fatal("owner retry did not reach its exact WAL confirmation", ownerTrace.calls.Load())
	}
	senderPool, _ := newRestrictedRecoverySenderFixture(t, p)
	senderConfig := senderPool.Config()
	senderConfig.MaxConns = 1
	senderTrace := &conditionalDecisionCancel{operation: "wal"}
	senderConfig.ConnConfig.Tracer = senderTrace
	faultPool, err := pgxpool.NewWithConfig(ctx, senderConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(faultPool.Close)
	sender := restarted
	sender.pool = faultPool
	sender.sender = true
	sender.keyID = ""
	sender.decryptionKeys = nil
	if result, err := sender.send(ctx, event.EventID); err == nil || result.Rejected || result.Saved || result.Record.Sequence != 0 {
		t.Fatal("restricted read retry acknowledged an unconfirmed disposition")
	}
	if senderTrace.calls.Load() != 1 {
		t.Fatal("restricted retry did not reach its exact WAL confirmation", senderTrace.calls.Load())
	}
	sender.pool = senderPool
	if result, err := sender.send(ctx, event.EventID); err != nil || !result.Rejected {
		t.Fatal("restricted retry could not recover", err)
	}
	if offline.calls.Load() != 0 {
		t.Fatal("immutable disposition attempted network I/O", offline.calls.Load())
	}
	after, receipt, saved := readConditionalDisposition(t, p, store, event.EventID)
	if !bytes.Equal(after, original) || receipt != nil || !bytes.Equal(saved, evidence) {
		t.Fatal("historical read retry rewrote immutable evidence")
	}
	t.Log("CONDITIONAL-DISPOSITION-RESUME actually_expired=true offline=true owner_wal_fault_refused=true restricted_wal_fault_refused=true first_evidence_preserved=true")
}
