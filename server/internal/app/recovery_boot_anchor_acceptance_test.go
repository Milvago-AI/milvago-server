package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Optional only while measuring the preceding implementation. The production
// current adapter must require this authenticated independent source.
func bindBootCurrentSource(target *recoveryJournalPostgresTarget, client *recoveryJournalClient) {
	if binder, ok := any(target).(interface{ setCurrentJournalSource(*recoveryJournalClient) }); ok {
		binder.setCurrentJournalSource(client)
	}
}

func TestRecoveryBootAnchorCurrentReceiptNeedsFirstIntentAndIndependentAcceptance(t *testing.T) {
	for _, mode := range []string{"no-local-first-intent", "sender-record-not-accepted"} {
		t.Run(mode, func(t *testing.T) {
			f := newBootAnchorFixture(t, true)
			ctx := context.Background()
			bindBootCurrentSource(f.target, f.store.client)
			fact := recoveryJournalFact{Version: 1, Organization: f.p.org, TargetType: "business", FloorMicros: time.Now().Add(-time.Hour).UnixMicro()}
			id := strings.Repeat("d", 32)
			var record recoveryJournalRecord
			var digest string
			var err error
			if mode == "no-local-first-intent" {
				event, err := sealRecoveryJournalFact(f.creator.keys[f.creator.keyID], recoveryJournalEnvelope{Version: 1, Instance: f.target.instance, EventID: id, KeyID: f.creator.keyID, Kind: "retention_floor"}, fact)
				if err != nil {
					t.Fatal(err)
				}
				record, err = f.store.client.append(ctx, event)
				if err != nil {
					t.Fatal(err)
				}
				digest, err = verifyRecoveryJournalRecord(f.target.publicKeys[record.SigningKey], record.SigningKey, f.target.instance, f.cursor.Sequence+1, f.cursor.Hash, record)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				tx := recoveryJournalProducerTx(t, f.p)
				event, err := f.creator.stage(ctx, tx, f.p.org, id, "retention_floor", fact)
				if err != nil {
					t.Fatal(err)
				}
				if err = tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{91}, ed25519.SeedSize))
				keyID := strings.Repeat("e", 32)
				f.target.publicKeys[keyID] = key.Public().(ed25519.PublicKey)
				record, err = signRecoveryJournalRecord(key, recoveryJournalRecord{Envelope: event, SigningKey: keyID, Sequence: f.cursor.Sequence + 1, Previous: f.cursor.Hash})
				if err != nil {
					t.Fatal(err)
				}
				digest, err = verifyRecoveryJournalRecord(f.target.publicKeys[keyID], keyID, f.target.instance, f.cursor.Sequence+1, f.cursor.Hash, record)
				if err != nil {
					t.Fatal("fixture is not a valid signature under a known nonactive key", err)
				}
				sender, _ := newRestrictedRecoverySenderFixture(t, f.p)
				if _, err = sender.Exec(ctx, `SELECT * FROM public.conversation_read_floors`); err == nil {
					t.Fatal("fixture sender already has direct application authority")
				}
				saved, err := beginDatabaseTx(ctx, sender)
				if err != nil {
					t.Fatal(err)
				}
				defer rollbackReadmodelWork(saved)
				if _, err = saved.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, f.target.instance); err != nil {
					t.Fatal(err)
				}
				wire, err := json.Marshal(record)
				if err != nil {
					t.Fatal(err)
				}
				defer clear(wire)
				tag, err := saved.Exec(ctx, `UPDATE public.recovery_journal_intents SET record=$3,record_hash=decode($4,'hex'),sequence=$5 WHERE instance=$1 AND event_id=$2`, f.target.instance, id, wire, digest, record.Sequence)
				if err != nil || tag.RowsAffected() != 1 {
					t.Fatal("restricted sender could not write its permitted receipt fields", err)
				}
				if err = saved.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				head, err := f.store.client.head(ctx, f.cursor.Sequence, f.cursor.Hash)
				if err != nil || head.Sequence != f.cursor.Sequence {
					t.Fatal("unaccepted fixture receipt unexpectedly exists in the external journal", err)
				}
			}
			before := f.snapshot(t)
			err = f.api.applyCurrentFact(ctx, f.cursor, record, digest, fact)
			if err == nil {
				t.Error("current owner accepted a receipt without its source-bound immutable first intent", mode)
			}
			if f.snapshot(t) != before {
				t.Error("unbound receipt changed the actual application floor or current cursor", mode)
			}
		})
	}
}
