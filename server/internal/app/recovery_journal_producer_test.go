package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func newRecoveryJournalProducerFixture(t *testing.T, lostAcknowledgement ...bool) (*projectionFixture, *recoveryJournalIntentStore, *recoveryJournalIntentCreator, recoveryJournalFact) {
	t.Helper()
	lost := len(lostAcknowledgement) > 0 && lostAcknowledgement[0]
	p, store, _, fact := newRecoveryJournalIntentFixture(t, lost)
	return recoveryJournalProducerOnFixture(t, p, store, fact)
}

func recoveryJournalProducerOnFixture(t *testing.T, p *projectionFixture, store *recoveryJournalIntentStore, fact recoveryJournalFact) (*projectionFixture, *recoveryJournalIntentStore, *recoveryJournalIntentCreator, recoveryJournalFact) {
	t.Helper()
	ctx := context.Background()
	for range 2 {
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := initializeRecoveryJournalProducer(ctx, tx, p.a.config.RuntimeRole); err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal("producer protocol did not initialize or resume", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION public.recovery_journal_membership_epoch(uuid,text),public.prepare_recovery_journal_intent(uuid,text,text,bytea),public.recovery_journal_intent_status(uuid,text,text),public.recovery_journal_retention_floor(uuid,text,text),public.require_recovery_intent_producer_context(uuid,text)`); err != nil {
			t.Error(err)
		}
	})
	creator := &recoveryJournalIntentCreator{instance: store.instance, keyID: store.keyID, keys: store.decryptionKeys, publicKeys: store.client.publicKeys}
	return p, store, creator, fact
}

func recoveryJournalProducerTx(t *testing.T, p *projectionFixture) pgx.Tx {
	t.Helper()
	tx, err := tenantTx(context.Background(), p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rollbackReadmodelWork(tx) })
	return tx
}

func TestRecoveryJournalProducerRuntimeStagesStableIntentWithoutRawTablePrivileges(t *testing.T) {
	p, store, creator, fact := newRecoveryJournalProducerFixture(t)
	ctx := context.Background()
	id := strings.Repeat("2", 32)
	tx := recoveryJournalProducerTx(t, p)
	original, err := creator.stage(ctx, tx, p.org, id, "revoke_identity", fact)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	tx = recoveryJournalProducerTx(t, p)
	retried, err := creator.stage(ctx, tx, p.org, id, "revoke_identity", fact)
	if err != nil || !bytes.Equal(original.Ciphertext, retried.Ciphertext) {
		t.Fatal("runtime retry did not reuse its committed encrypted decision", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := p.a.db.Exec(ctx, `SELECT * FROM public.recovery_journal_intents`); err == nil {
		t.Fatal("API runtime read private intent storage directly")
	}
	delivery, err := store.send(ctx, id)
	if err != nil || !delivery.Saved {
		t.Fatal("runtime intent did not receive an externally signed durable receipt", err)
	}
	tx = recoveryJournalProducerTx(t, p)
	event, record, found, err := creator.status(ctx, tx, p.org, id)
	if err != nil || !found || record.Sequence != 1 || !bytes.Equal(event.Ciphertext, original.Ciphertext) {
		t.Fatal("runtime status did not verify its exact original signed receipt", found, err)
	}
	rollbackReadmodelWork(tx)
}

func TestRecoveryJournalProducerRuntimeRollbackDoesNotPublishOrReserveDecision(t *testing.T) {
	p, store, creator, fact := newRecoveryJournalProducerFixture(t)
	ctx := context.Background()
	id := strings.Repeat("2", 32)
	tx := recoveryJournalProducerTx(t, p)
	if _, err := creator.stage(ctx, tx, p.org, id, "revoke_identity", fact); err != nil {
		t.Fatal(err)
	}
	rollbackReadmodelWork(tx)
	if progress, err := store.deliverOldest(ctx); err != nil || progress {
		t.Fatal("rolled-back runtime decision escaped to the external journal", err)
	}
	tx = recoveryJournalProducerTx(t, p)
	_, _, found, err := creator.status(ctx, tx, p.org, id)
	if err != nil || found {
		t.Fatal("rolled-back decision retained a status or identity reservation", found, err)
	}
	rollbackReadmodelWork(tx)
}

func TestRecoveryJournalProducerRefusesChangedFactAndCrossOrganizationLookup(t *testing.T) {
	p, owner, creator, fact := newRecoveryJournalProducerFixture(t)
	ctx := context.Background()
	id := strings.Repeat("2", 32)
	tx := recoveryJournalProducerTx(t, p)
	if _, err := creator.stage(ctx, tx, p.org, id, "revoke_identity", fact); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	changed := fact
	changed.Target = "99999999-9999-4999-8999-999999999999"
	tx = recoveryJournalProducerTx(t, p)
	if _, err := creator.stage(ctx, tx, p.org, id, "revoke_identity", changed); !errors.Is(err, errRecoveryJournalConflict) {
		t.Fatal("same operation accepted a changed target", err)
	}
	rollbackReadmodelWork(tx)
	tx = recoveryJournalProducerTx(t, p)
	if _, _, _, err := creator.status(ctx, tx, "99999999-9999-4999-8999-999999999999", id); err == nil {
		t.Fatal("caller organization context was replaced by the status parameter")
	}
	rollbackReadmodelWork(tx)
	foreign := fact
	foreign.Organization = "99999999-9999-4999-8999-999999999999"
	foreignID := strings.Repeat("3", 32)
	if _, err := owner.stage(ctx, foreignID, "revoke_identity", foreign); err != nil {
		t.Fatal(err)
	}
	tx = recoveryJournalProducerTx(t, p)
	if _, _, found, err := creator.status(ctx, tx, p.org, foreignID); err != nil || found {
		t.Fatal("valid caller context read another organization's encrypted decision", found, err)
	}
	rollbackReadmodelWork(tx)
}

func TestRecoveryJournalProducerSQLRejectsNoncanonicalAndMalformedWire(t *testing.T) {
	p, _, creator, fact := newRecoveryJournalProducerFixture(t)
	ctx := context.Background()
	id := strings.Repeat("2", 32)
	event, err := sealRecoveryJournalFact(creator.keys[creator.keyID], recoveryJournalEnvelope{Version: 1, Instance: creator.instance, EventID: id, KeyID: creator.keyID, Kind: "revoke_identity"}, fact)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{[]byte(`"image"`), []byte(`[]`), []byte(`null`), []byte(`{}`), append(bytes.Clone(wire), ' '), append(bytes.Clone(wire[:len(wire)-1]), []byte(`,"v":1}`)...), bytes.Repeat([]byte{'x'}, recoveryJournalWireLimit+1)} {
		tx := recoveryJournalProducerTx(t, p)
		if _, err := tx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, creator.instance); err != nil {
			t.Fatal(err)
		}
		var saved []byte
		err := tx.QueryRow(ctx, `SELECT public.prepare_recovery_journal_intent($1,$2,$3,$4)`, p.org, creator.instance, id, bad).Scan(&saved)
		rollbackReadmodelWork(tx)
		if err == nil {
			t.Fatal("malformed producer wire reached durable storage")
		}
	}
}
