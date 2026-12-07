package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestRecoveryJournalConditionalProducerSQLAcceptsCanonicalExpectedHead(t *testing.T) {
	for _, root := range []bool{true, false} {
		name := "nonroot"
		if root {
			name = "root"
		}
		t.Run(name, func(t *testing.T) {
			p, _, creator, fact := newRecoveryJournalProducerFixture(t)
			ctx := context.Background()
			event := recoveryJournalEnvelope{Version: 1, Instance: creator.instance, EventID: strings.Repeat("2", 32),
				KeyID: creator.keyID, Kind: "revoke_identity", ExpectedSequence: 7, ExpectedHash: strings.Repeat("a", 64)}
			if root {
				event.ExpectedSequence, event.ExpectedHash = 0, recoveryJournalRootHash
			}
			event, err := sealRecoveryJournalFact(creator.keys[creator.keyID], event, fact)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := json.Marshal(event)
			if err != nil {
				t.Fatal(err)
			}
			tx := recoveryJournalProducerTx(t, p)
			if _, err := tx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, creator.instance); err != nil {
				t.Fatal(err)
			}
			var saved []byte
			err = tx.QueryRow(ctx, `SELECT public.prepare_recovery_journal_intent($1,$2,$3,$4)`,
				p.org, creator.instance, event.EventID, wire).Scan(&saved)
			if err != nil || !bytes.Equal(saved, wire) {
				t.Fatal("runtime producer refused the canonical conditional decision", err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRecoveryJournalConditionalProducerPreservesFirstContextAcrossRetriesAndRotation(t *testing.T) {
	p, _, creator, fact := newRecoveryJournalProducerFixture(t)
	ctx := context.Background()
	id := strings.Repeat("2", 32)
	expected := recoveryJournalReplayCursor{Hash: recoveryJournalRootHash}
	tx := recoveryJournalProducerTx(t, p)
	original, err := creator.stageAtHead(ctx, tx, p.org, id, "revoke_identity", fact, expected)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	creator.keyID = strings.Repeat("9", 32)
	creator.keys[creator.keyID] = bytes.Repeat([]byte{45}, 32)
	tx = recoveryJournalProducerTx(t, p)
	retried, err := creator.stageAtHead(ctx, tx, p.org, id, "revoke_identity", fact, expected)
	wanted, _ := json.Marshal(original)
	actual, _ := json.Marshal(retried)
	if err != nil || !bytes.Equal(wanted, actual) {
		t.Fatal("key rotation replaced the first authorized encrypted intent", err)
	}
	rollbackReadmodelWork(tx)
	for _, changed := range []recoveryJournalReplayCursor{
		{Sequence: 1, Hash: strings.Repeat("a", 64)},
		{Sequence: 1, Hash: strings.Repeat("b", 64)},
	} {
		tx = recoveryJournalProducerTx(t, p)
		if _, err := creator.stageAtHead(ctx, tx, p.org, id, "revoke_identity", fact, changed); !errors.Is(err, errRecoveryJournalConflict) {
			t.Fatal("an immutable decision was rebound to a different authorization history", err)
		}
		rollbackReadmodelWork(tx)
	}
	tx = recoveryJournalProducerTx(t, p)
	if _, err := creator.stage(ctx, tx, p.org, id, "revoke_identity", fact); !errors.Is(err, errRecoveryJournalConflict) {
		t.Fatal("legacy staging silently removed a committed conditional expectation", err)
	}
	rollbackReadmodelWork(tx)
	legacyID := strings.Repeat("3", 32)
	tx = recoveryJournalProducerTx(t, p)
	if _, err := creator.stage(ctx, tx, p.org, legacyID, "revoke_identity", fact); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	tx = recoveryJournalProducerTx(t, p)
	if _, err := creator.stageAtHead(ctx, tx, p.org, legacyID, "revoke_identity", fact, expected); !errors.Is(err, errRecoveryJournalConflict) {
		t.Fatal("conditional staging silently reused an unconditional decision", err)
	}
	rollbackReadmodelWork(tx)
}

func TestRecoveryJournalConditionalProducerLostReceiptSurvivesLaterJournalRecords(t *testing.T) {
	p, store, creator, fact := newRecoveryJournalProducerFixture(t, true)
	ctx := context.Background()
	id := strings.Repeat("2", 32)
	expected := recoveryJournalReplayCursor{Hash: recoveryJournalRootHash}
	tx := recoveryJournalProducerTx(t, p)
	original, err := creator.stageAtHead(ctx, tx, p.org, id, "revoke_identity", fact, expected)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if delivery, err := store.send(ctx, id); err == nil || delivery.Saved || delivery.Record.Sequence != 0 {
		t.Fatal("a lost response was falsely acknowledged", delivery.Saved, err)
	}
	laterID := strings.Repeat("3", 32)
	if _, err := store.stage(ctx, laterID, "revoke_identity", fact); err != nil {
		t.Fatal(err)
	}
	if delivery, err := store.send(ctx, laterID); err != nil || !delivery.Saved || delivery.Record.Sequence != 2 {
		t.Fatal("later independent decision did not reach the journal", err)
	}
	tx = recoveryJournalProducerTx(t, p)
	retried, err := creator.stageAtHead(ctx, tx, p.org, id, "revoke_identity", fact, expected)
	if err != nil || !bytes.Equal(retried.Ciphertext, original.Ciphertext) || retried.ExpectedHash != expected.Hash {
		t.Fatal("lost-receipt retry replaced its original context", err)
	}
	rollbackReadmodelWork(tx)
	if delivery, err := store.send(ctx, id); err != nil || !delivery.Saved || delivery.Record.Sequence != 1 {
		t.Fatal("later journal activity prevented recovery of the original durable receipt", err)
	}
	tx = recoveryJournalProducerTx(t, p)
	event, receipt, found, err := creator.status(ctx, tx, p.org, id)
	if err != nil || !found || receipt.Sequence != 1 || !bytes.Equal(event.Ciphertext, original.Ciphertext) || event.ExpectedHash != expected.Hash {
		t.Fatal("runtime status lost the exact conditional decision and receipt", found, err)
	}
	rollbackReadmodelWork(tx)
}

func TestRecoveryJournalConditionalProducerStaleDecisionCannotBeRebasedOrAcknowledged(t *testing.T) {
	p, store, creator, fact := newRecoveryJournalProducerFixture(t)
	ctx := context.Background()
	priorID := strings.Repeat("3", 32)
	if _, err := store.stage(ctx, priorID, "revoke_identity", fact); err != nil {
		t.Fatal(err)
	}
	if delivery, err := store.send(ctx, priorID); err != nil || !delivery.Saved {
		t.Fatal(err)
	}
	id := strings.Repeat("2", 32)
	tx := recoveryJournalProducerTx(t, p)
	original, err := creator.stageAtHead(ctx, tx, p.org, id, "revoke_identity", fact, recoveryJournalReplayCursor{Hash: recoveryJournalRootHash})
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if delivery, err := store.send(ctx, id); !errors.Is(err, errRecoveryJournalHeadChanged) || delivery.Saved || delivery.Record.Sequence != 0 {
			t.Fatal("a stale unaccepted decision was rebased or acknowledged", err)
		}
	}
	head, err := store.client.head(ctx, 0, recoveryJournalRootHash)
	if err != nil || head.Sequence != 1 {
		t.Fatal("rejected decisions changed the authoritative history", err)
	}
	fresh := recoveryJournalReplayCursor{Sequence: head.Sequence, Hash: head.Hash}
	tx = recoveryJournalProducerTx(t, p)
	if _, err := creator.stageAtHead(ctx, tx, p.org, id, "revoke_identity", fact, fresh); !errors.Is(err, errRecoveryJournalConflict) {
		t.Fatal("a stale immutable intent accepted a refreshed authorization context", err)
	}
	rollbackReadmodelWork(tx)
	tx = recoveryJournalProducerTx(t, p)
	event, receipt, found, err := creator.status(ctx, tx, p.org, id)
	if err != nil || !found || receipt.Sequence != 0 || event.ExpectedHash != recoveryJournalRootHash || !bytes.Equal(event.Ciphertext, original.Ciphertext) {
		t.Fatal("a rejected decision lost its pending immutable evidence", found, err)
	}
	rollbackReadmodelWork(tx)
	// A separate synthetic authorization uses a new immutable decision identity.
	freshID := strings.Repeat("4", 32)
	tx = recoveryJournalProducerTx(t, p)
	if _, err := creator.stageAtHead(ctx, tx, p.org, freshID, "revoke_identity", fact, fresh); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if delivery, err := store.send(ctx, freshID); err != nil || !delivery.Saved || delivery.Record.Sequence != 2 {
		t.Fatal("a separately authorized new decision could not extend the current history", err)
	}
}

func TestRecoveryJournalConditionalProducerSQLRejectsMalformedOrAmbiguousExpectation(t *testing.T) {
	p, _, creator, fact := newRecoveryJournalProducerFixture(t)
	ctx := context.Background()
	id := strings.Repeat("2", 32)
	event, err := sealRecoveryJournalFact(creator.keys[creator.keyID], recoveryJournalEnvelope{Version: 1, Instance: creator.instance,
		EventID: id, KeyID: creator.keyID, Kind: "revoke_identity", ExpectedSequence: 7, ExpectedHash: strings.Repeat("a", 64)}, fact)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := json.Marshal(event)
	replace := func(before, after string) []byte { return bytes.Replace(wire, []byte(before), []byte(after), 1) }
	for name, bad := range map[string][]byte{
		"missing_hash":          replace(`,"expected_hash":"`+strings.Repeat("a", 64)+`"`, ""),
		"missing_sequence":      replace(`,"expected_sequence":7`, ""),
		"initial_explicit_zero": bytes.Replace(replace(`"expected_sequence":7`, `"expected_sequence":0`), []byte(strings.Repeat("a", 64)), []byte(recoveryJournalRootHash), 1),
		"overflow":              replace(`"expected_sequence":7`, `"expected_sequence":9223372036854775808`),
		"fraction":              replace(`"expected_sequence":7`, `"expected_sequence":7.5`),
		"exponent":              replace(`"expected_sequence":7`, `"expected_sequence":7e0`),
		"negative":              replace(`"expected_sequence":7`, `"expected_sequence":-1`),
		"string_sequence":       replace(`"expected_sequence":7`, `"expected_sequence":"7"`),
		"null_sequence":         replace(`"expected_sequence":7`, `"expected_sequence":null`),
		"uppercase_hash":        replace(strings.Repeat("a", 64), strings.Repeat("A", 64)),
		"image_hash":            replace(strings.Repeat("a", 64), "data:image/png;base64,AAAA"),
		"null_hash":             replace(`"expected_hash":"`+strings.Repeat("a", 64)+`"`, `"expected_hash":null`),
		"duplicate":             replace(`"expected_sequence":7`, `"expected_sequence":7,"expected_sequence":7`),
		"unknown":               replace(`"expected_sequence":7`, `"expected_sequence":7,"ignored":true`),
	} {
		t.Run(name, func(t *testing.T) {
			tx := recoveryJournalProducerTx(t, p)
			if _, err := tx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, creator.instance); err != nil {
				t.Fatal(err)
			}
			var saved []byte
			err := tx.QueryRow(ctx, `SELECT public.prepare_recovery_journal_intent($1,$2,$3,$4)`, p.org, creator.instance, id, bad).Scan(&saved)
			rollbackReadmodelWork(tx)
			var postgres interface{ SQLState() string }
			if !errors.As(err, &postgres) || postgres.SQLState() != "22023" {
				t.Fatal("malformed authorization context reached the durable producer", err)
			}
		})
	}
	tx := recoveryJournalProducerTx(t, p)
	if _, _, found, err := creator.status(ctx, tx, p.org, id); err != nil || found {
		t.Fatal("malformed authorization input reserved an immutable decision", found, err)
	}
	rollbackReadmodelWork(tx)
}
