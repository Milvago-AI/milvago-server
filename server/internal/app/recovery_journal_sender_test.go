package app

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"
)

func TestRecoveryJournalSenderRetriesLostResponseAndDrainsDurableQueue(t *testing.T) {
	_, store, journal, fact := newRecoveryJournalIntentFixture(t, true)
	for n := 1; n <= 8; n++ {
		if _, err := store.stage(context.Background(), fmt.Sprintf("%032x", n), "revoke_identity", fact); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- runRecoveryJournalIntentSender(ctx, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	deadline := time.Now().Add(8 * time.Second)
	for {
		tx, err := store.begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var saved int
		err = tx.QueryRow(context.Background(), `SELECT count(*) FROM public.recovery_journal_intents WHERE instance=$1 AND record IS NOT NULL`, store.instance).Scan(&saved)
		rollbackReadmodelWork(tx)
		if err != nil {
			t.Fatal(err)
		}
		if saved == 8 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("durable sender did not retry and drain its pending intents", saved)
		}
		time.Sleep(25 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sender shutdown did not join its in-flight work")
	}
	challenge, err := newRecoveryJournalChallenge()
	if err != nil {
		t.Fatal(err)
	}
	head, err := journal.store.head(context.Background(), challenge)
	if err != nil || head.Sequence != 8 {
		t.Fatal("lost response changed the exact externally committed event count", head.Sequence, err)
	}
	if progress, err := store.deliverOldest(context.Background()); err != nil || progress {
		t.Fatal("completed durable queue started another delivery", err)
	}
}
