package app

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
)

func newRecoveryJournalIntentFixture(t *testing.T, lostAcknowledgement bool) (*projectionFixture, *recoveryJournalIntentStore, *recoveryJournalStorageFixture, recoveryJournalFact) {
	t.Helper()
	p, _, _, fact, _, _ := newRecoveryJournalCheckpointFixture(t)
	return recoveryJournalIntentOnFixture(t, p, fact, lostAcknowledgement)
}

func recoveryJournalIntentOnFixture(t *testing.T, p *projectionFixture, fact recoveryJournalFact, lostAcknowledgement bool) (*projectionFixture, *recoveryJournalIntentStore, *recoveryJournalStorageFixture, recoveryJournalFact) {
	t.Helper()
	journal := newRecoveryJournalStorageFixture(t)
	var lost atomic.Bool
	lost.Store(lostAcknowledgement)
	authority := recoveryJournalHTTPFaultAuthority{appendFunc: func(ctx context.Context, event recoveryJournalEnvelope) (recoveryJournalRecord, error) {
		record, err := journal.store.append(ctx, event)
		if err == nil && lost.CompareAndSwap(true, false) {
			return recoveryJournalRecord{}, errors.New("synthetic response loss after external journal commit")
		}
		return record, err
	}, headFunc: journal.store.head, pageFunc: journal.store.page, acceptedFunc: journal.store.acceptedProof}
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, authority, tlsFixture)
	client, err := newRecoveryJournalClient(service.URL, journal.store.instance, journal.store.signingKey, journal.store.publicKeys, tlsFixture.client, tlsFixture.roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.http.CloseIdleConnections)
	for range 2 {
		if err := initializeRecoveryJournalIntents(context.Background(), p.admin, journal.store.instance); err != nil {
			t.Fatal("private intent storage did not initialize or resume", err)
		}
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TABLE public.recovery_journal_profile_rejections; DROP FUNCTION public.require_recovery_profile_rejection();
 DROP TABLE public.recovery_journal_intents; DROP FUNCTION public.require_recovery_journal_intent_immutability()`); err != nil {
			t.Error(err)
		}
	})
	store := &recoveryJournalIntentStore{pool: p.admin, instance: journal.store.instance, keyID: strings.Repeat("3", 32),
		decryptionKeys: map[string][]byte{strings.Repeat("3", 32): journal.master}, client: client}
	return p, store, journal, fact
}

func TestRecoveryJournalIntentsLostAcknowledgementRetriesIdenticalDurableCiphertext(t *testing.T) {
	_, store, journal, fact := newRecoveryJournalIntentFixture(t, true)
	ctx := context.Background()
	id := strings.Repeat("2", 32)
	original, err := store.stage(ctx, id, "revoke_identity", fact)
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.send(ctx, id)
	if err == nil || first.Saved || first.Record.Sequence != 0 {
		t.Fatal("lost external response was falsely acknowledged", first.Saved, err)
	}
	for range 2 {
		restaged, err := store.stage(ctx, id, "revoke_identity", fact)
		if err != nil || !bytes.Equal(original.Ciphertext, restaged.Ciphertext) {
			t.Fatal("retry re-encrypted a durable journal intent", err)
		}
		delivery, err := store.send(ctx, id)
		if err != nil || !delivery.Saved || delivery.Record.Sequence != 1 || !bytes.Equal(delivery.Record.Envelope.Ciphertext, original.Ciphertext) {
			t.Fatal("lost-ack retry changed its event, sequence or receipt", delivery.Saved, err)
		}
	}
	challenge, err := newRecoveryJournalChallenge()
	if err != nil {
		t.Fatal(err)
	}
	head, err := journal.store.head(ctx, challenge)
	if err != nil || head.Sequence != 1 {
		t.Fatal("lost acknowledgement allocated more than one external record", head.Sequence, err)
	}
	changed := fact
	changed.Target = "99999999-9999-4999-8999-999999999999"
	if _, err := store.stage(ctx, id, "revoke_identity", changed); !errors.Is(err, errRecoveryJournalConflict) {
		t.Fatal("event identity accepted a different restrictive decision", err)
	}
}

func TestRecoveryJournalIntentsConcurrentStagingAndKeyRotationPreserveFirstEnvelope(t *testing.T) {
	_, store, _, fact := newRecoveryJournalIntentFixture(t, false)
	id := strings.Repeat("2", 32)
	type result struct {
		event recoveryJournalEnvelope
		err   error
	}
	results := make(chan result, 8)
	var group sync.WaitGroup
	for range 8 {
		group.Add(1)
		go func() {
			defer group.Done()
			event, err := store.stage(context.Background(), id, "revoke_identity", fact)
			results <- result{event: event, err: err}
		}()
	}
	group.Wait()
	close(results)
	var original recoveryJournalEnvelope
	for result := range results {
		if result.err != nil {
			t.Fatal(result.err)
		}
		if original.EventID == "" {
			original = result.event
		}
		if result.event.KeyID != original.KeyID || !bytes.Equal(result.event.Ciphertext, original.Ciphertext) {
			t.Fatal("concurrent staging created competing ciphertext for one intent")
		}
	}
	store.keyID = strings.Repeat("9", 32)
	store.decryptionKeys[store.keyID] = bytes.Repeat([]byte{45}, 32)
	retried, err := store.stage(context.Background(), id, "revoke_identity", fact)
	if err != nil || retried.KeyID != original.KeyID || !bytes.Equal(retried.Ciphertext, original.Ciphertext) {
		t.Fatal("key rotation replaced an unacknowledged original envelope", err)
	}
	next, err := store.stage(context.Background(), strings.Repeat("4", 32), "revoke_identity", fact)
	if err != nil || next.KeyID != store.keyID || bytes.Equal(next.Ciphertext, original.Ciphertext) {
		t.Fatal("new intent did not use the rotated key", err)
	}
}

func TestRecoveryJournalIntentsOwnerCannotRewriteRemoveOrAcknowledgeWithoutGuard(t *testing.T) {
	p, store, _, fact := newRecoveryJournalIntentFixture(t, false)
	ctx := context.Background()
	id := strings.Repeat("2", 32)
	if _, err := store.stage(ctx, id, "revoke_identity", fact); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`UPDATE public.recovery_journal_intents SET created_at=clock_timestamp()`,
		`UPDATE public.recovery_journal_intents SET organization_id='99999999-9999-4999-8999-999999999999'::uuid`,
		`DELETE FROM public.recovery_journal_intents`,
		`TRUNCATE public.recovery_journal_intents`,
	} {
		tx, err := store.begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, statement)
		rollbackReadmodelWork(tx)
		var state interface{ SQLState() string }
		if !errors.As(err, &state) || state.SQLState() != "42501" {
			t.Fatal("intent mutation escaped its native immutability fence", err)
		}
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.recovery_journal_intents DISABLE TRIGGER recovery_journal_intent_no_rewrite`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.send(ctx, id); err == nil {
		t.Fatal("intent delivery ignored a disabled immutability guard")
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.recovery_journal_intents ENABLE TRIGGER recovery_journal_intent_no_rewrite;
 DROP INDEX public.recovery_journal_intents_pending`); err != nil {
		t.Fatal(err)
	}
	if err := initializeRecoveryJournalIntents(ctx, p.admin, store.instance); err == nil {
		t.Fatal("existing intent storage silently rebuilt its missing index in a blocking migration")
	}
}

func TestRecoveryJournalIntentsExternalAcceptanceSurvivesLocalReceiptFailure(t *testing.T) {
	p, store, journal, fact := newRecoveryJournalIntentFixture(t, false)
	ctx := context.Background()
	id := strings.Repeat("2", 32)
	if _, err := store.stage(ctx, id, "revoke_identity", fact); err != nil {
		t.Fatal(err)
	}
	var drop atomic.Bool
	authority := recoveryJournalHTTPFaultAuthority{appendFunc: func(ctx context.Context, event recoveryJournalEnvelope) (recoveryJournalRecord, error) {
		record, err := journal.store.append(ctx, event)
		if err == nil && drop.CompareAndSwap(false, true) {
			// ACCESS EXCLUSIVE NOWAIT proves send released its database transaction
			// before crossing the network; then inject only a local receipt failure.
			tx, lockErr := p.admin.BeginTx(ctx, pgx.TxOptions{})
			if lockErr != nil {
				return recoveryJournalRecord{}, lockErr
			}
			defer rollbackReadmodelWork(tx)
			if _, lockErr = tx.Exec(ctx, `LOCK TABLE public.recovery_journal_intents IN ACCESS EXCLUSIVE MODE NOWAIT;
 DROP INDEX public.recovery_journal_intents_pending`); lockErr != nil {
				return recoveryJournalRecord{}, lockErr
			}
			if lockErr = tx.Commit(ctx); lockErr != nil {
				return recoveryJournalRecord{}, lockErr
			}
		}
		return record, err
	}}
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, authority, tlsFixture)
	client, err := newRecoveryJournalClient(service.URL, journal.store.instance, journal.store.signingKey, journal.store.publicKeys, tlsFixture.client, tlsFixture.roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.http.CloseIdleConnections)
	store.client = client
	delivery, err := store.send(ctx, id)
	if err == nil || delivery.Saved || delivery.Record.Sequence != 1 {
		t.Fatal("local receipt failure lost authenticated external acceptance", delivery.Saved, err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE INDEX CONCURRENTLY recovery_journal_intents_pending ON public.recovery_journal_intents(instance,created_at,event_id) WHERE record IS NULL`); err != nil {
		t.Fatal(err)
	}
	delivery, err = store.send(ctx, id)
	if err != nil || !delivery.Saved || delivery.Record.Sequence != 1 {
		t.Fatal("receipt repair did not reuse the external committed record", delivery.Saved, err)
	}
}

func TestRecoveryJournalIntentsRejectsWeakenedExistingConstraintWithoutRepairingIt(t *testing.T) {
	p, store, _, _ := newRecoveryJournalIntentFixture(t, false)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.recovery_journal_intents DROP CONSTRAINT recovery_journal_intents_sequence_check;
 ALTER TABLE public.recovery_journal_intents ADD CONSTRAINT recovery_journal_intents_sequence_check CHECK(sequence>=0)`); err != nil {
		t.Fatal(err)
	}
	if err := initializeRecoveryJournalIntents(ctx, p.admin, store.instance); err == nil {
		t.Fatal("same-count weaker CHECK contract was accepted as compatible storage")
	}
	var unchanged bool
	if err := p.admin.QueryRow(ctx, `SELECT pg_get_expr(conbin,conrelid)='(sequence >= 0)' FROM pg_constraint
 WHERE conrelid='public.recovery_journal_intents'::regclass AND conname='recovery_journal_intents_sequence_check'`).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("refused migration silently rewrote an incompatible operator table", err)
	}
}
