package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestRecoveryJournalAcceptanceCommitLeavesNoRuntimeTransactionAcrossTLS(t *testing.T) {
	p, store, creator, fact := newRecoveryJournalProducerFixture(t)
	ctx := context.Background()
	id := strings.Repeat("2", 32)
	originalClient := store.client
	tlsFixture := newRecoveryJournalTLSFixture(t)
	authority := recoveryJournalHTTPFaultAuthority{appendFunc: func(ctx context.Context, event recoveryJournalEnvelope) (recoveryJournalRecord, error) {
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			return recoveryJournalRecord{}, err
		}
		defer rollbackReadmodelWork(tx)
		if _, err := tx.Exec(ctx, `LOCK TABLE public.recovery_journal_intents IN ACCESS EXCLUSIVE MODE NOWAIT`); err != nil {
			return recoveryJournalRecord{}, err
		}
		rollbackReadmodelWork(tx)
		return originalClient.append(ctx, event)
	}}
	service := startRecoveryJournalHTTPFixture(t, authority, tlsFixture)
	client, err := newRecoveryJournalClient(service.URL, creator.instance, originalClient.signingKey, originalClient.publicKeys, tlsFixture.client, tlsFixture.roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.http.CloseIdleConnections)
	tx := recoveryJournalProducerTx(t, p)
	accepted, err := commitAuthorizedRecoveryIntent(ctx, tx, creator, client, p.org, id, "revoke_identity", fact)
	if err != nil || accepted.EventID != id || accepted.Record.Sequence != 1 {
		t.Fatal("authorized intent was not externally accepted after releasing its SQL transaction", err)
	}
	if err := tx.Commit(ctx); !errors.Is(err, pgx.ErrTxClosed) {
		t.Fatal("acceptance left its original request transaction active", err)
	}
}

func TestRecoveryJournalAcceptanceLostReplyKeepsPendingIntentWithoutFalseReceipt(t *testing.T) {
	p, store, creator, fact := newRecoveryJournalProducerFixture(t, true)
	ctx := context.Background()
	id := strings.Repeat("2", 32)
	tx := recoveryJournalProducerTx(t, p)
	accepted, err := commitAuthorizedRecoveryIntent(ctx, tx, creator, store.client, p.org, id, "revoke_identity", fact)
	if err == nil || accepted.EventID != id || accepted.Record.Sequence != 0 {
		t.Fatal("lost remote reply falsely acknowledged external acceptance", accepted.EventID, err)
	}
	if progress, err := store.deliverOldest(ctx); err != nil || !progress {
		t.Fatal("sender did not recover the committed intent after request response loss", err)
	}
	tx = recoveryJournalProducerTx(t, p)
	_, record, found, err := creator.status(ctx, tx, p.org, id)
	if err != nil || !found || record.Sequence != 1 {
		t.Fatal("recovered acceptance allocated a different operation or sequence", found, err)
	}
	rollbackReadmodelWork(tx)
}
