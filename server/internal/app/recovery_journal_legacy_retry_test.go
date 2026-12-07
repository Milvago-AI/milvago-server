package app

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestRecoveryJournalLegacyProfileConcurrentDispositionRetryConfirmsWAL(t *testing.T) {
	p, store, journal, fact := newRecoveryJournalIntentFixture(t, false)
	_, _, creator, _ := recoveryJournalProducerOnFixture(t, p, store, fact)
	recoveryProfileFaultClient(t, store, journal, false)
	ctx := context.Background()
	winner := recoveryStageProfileProposal(t, p, creator, strings.Repeat("2", 32))
	loser := recoveryStageProfileProposal(t, p, creator, strings.Repeat("3", 32))
	if _, err := journal.store.append(ctx, winner); err != nil {
		t.Fatal(err)
	}
	if result, err := store.resolveProfileProposal(ctx, loser); err != nil || !result.Rejected {
		t.Fatal("fixture could not persist its first profile disposition", err)
	}
	original, _, evidence := readConditionalDisposition(t, p, store, loser.EventID)
	senderPool, _ := newRestrictedRecoverySenderFixture(t, p)
	for _, principal := range []string{"owner", "sender"} {
		t.Run(principal, func(t *testing.T) {
			base := p.admin
			if principal == "sender" {
				base = senderPool
			}
			config := base.Config()
			config.MaxConns = 1
			tracer := &conditionalDecisionCancel{operation: "wal"}
			config.ConnConfig.Tracer = tracer
			pool, err := pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(pool.Close)
			retry := *store
			retry.pool = pool
			retry.sender = principal == "sender"
			if retry.sender {
				retry.keyID = ""
				retry.decryptionKeys = nil
			}
			// A second sender can enter this path after reading pending state
			// before the first sender committed its immutable disposition.
			if result, err := retry.resolveProfileProposal(ctx, loser); err == nil || result.Rejected || result.Saved || result.Record.Sequence != 0 {
				t.Error("conflicting profile retry claimed durable rejection without WAL confirmation")
			}
			if tracer.calls.Load() != 1 {
				t.Error("profile conflict retry did not reach its exact WAL confirmation", tracer.calls.Load())
			}
			if result, err := store.resolveProfileProposal(ctx, loser); err != nil || !result.Rejected {
				t.Fatal("profile retry did not recover after confirmation failure", err)
			}
		})
	}
	after, receipt, saved := readConditionalDisposition(t, p, store, loser.EventID)
	if !bytes.Equal(original, after) || receipt != nil || !bytes.Equal(evidence, saved) {
		t.Fatal("profile conflict retry rewrote its first evidence or invented acceptance")
	}
}
