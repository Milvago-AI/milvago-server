package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type recoveryMembershipProfileBootstrapper interface {
	bindMembershipProfile(context.Context, string) (recoveryJournalRecord, error)
}

type recoveryMembershipBootstrapFaultAuthority struct {
	*recoveryJournalStore
	beforeAppend func(context.Context, recoveryJournalEnvelope) error
	beforeRead   func(context.Context) error
}

func (authority recoveryMembershipBootstrapFaultAuthority) append(ctx context.Context, event recoveryJournalEnvelope) (recoveryJournalRecord, error) {
	if authority.beforeAppend != nil {
		if err := authority.beforeAppend(ctx, event); err != nil {
			return recoveryJournalRecord{}, err
		}
	}
	return authority.recoveryJournalStore.append(ctx, event)
}

func (authority recoveryMembershipBootstrapFaultAuthority) head(ctx context.Context, challenge string) (recoveryJournalHead, error) {
	if authority.beforeRead != nil {
		if err := authority.beforeRead(ctx); err != nil {
			return recoveryJournalHead{}, err
		}
	}
	return authority.recoveryJournalStore.head(ctx, challenge)
}

func (authority recoveryMembershipBootstrapFaultAuthority) membershipProfile(ctx context.Context, sequence uint64, hash string) (recoveryJournalRecord, error) {
	if authority.beforeRead != nil {
		if err := authority.beforeRead(ctx); err != nil {
			return recoveryJournalRecord{}, err
		}
	}
	return authority.recoveryJournalStore.membershipProfile(ctx, sequence, hash)
}

func recoveryMembershipBootstrapFaultClient(t *testing.T, store *recoveryJournalIntentStore, authority recoveryMembershipBootstrapFaultAuthority) {
	t.Helper()
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, authority, tlsFixture)
	client, err := newRecoveryJournalClient(service.URL, store.instance, authority.signingKey, authority.publicKeys, tlsFixture.client, tlsFixture.roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.http.CloseIdleConnections)
	store.client = client
}

func TestRecoveryMembershipBootstrapRecoversInterruptedIntentAndAcceptedReceiptAcrossKeyRotation(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		name := "before_acceptance"
		if accepted {
			name = "after_acceptance"
		}
		t.Run(name, func(t *testing.T) {
			p, store, journal := newRecoveryMembershipBootstrapFixture(t)
			var interrupt atomic.Bool
			interrupt.Store(true)
			recoveryMembershipBootstrapFaultClient(t, store, recoveryMembershipBootstrapFaultAuthority{recoveryJournalStore: journal.store, beforeAppend: func(ctx context.Context, event recoveryJournalEnvelope) error {
				if interrupt.CompareAndSwap(true, false) {
					if accepted {
						if _, err := journal.store.append(ctx, event); err != nil {
							return err
						}
					}
					return errors.New("synthetic interrupted bootstrap response")
				}
				return nil
			}})
			controller := recoveryMembershipBootstrapper(t, store)
			if record, err := controller.bindMembershipProfile(context.Background(), p.org); err == nil || record.Sequence != 0 {
				t.Fatal("an interrupted bootstrap falsely completed", err)
			}
			tx, err := store.begin(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var before, receipt []byte
			err = tx.QueryRow(context.Background(), `SELECT envelope,record FROM public.recovery_journal_intents`).Scan(&before, &receipt)
			rollbackReadmodelWork(tx)
			if err != nil || receipt != nil {
				t.Fatal("interrupted intent missing or falsely acknowledged", err)
			}
			store.keyID = strings.Repeat("9", 32)
			store.decryptionKeys[store.keyID] = bytes.Repeat([]byte{45}, 32)
			record, err := controller.bindMembershipProfile(context.Background(), p.org)
			actual, _ := json.Marshal(record.Envelope)
			if err != nil || record.Sequence != 1 || !bytes.Equal(before, actual) {
				t.Fatal("bootstrap retry replaced the first ciphertext after key rotation", err)
			}
			tx, err = store.begin(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var count, acknowledged int
			err = tx.QueryRow(context.Background(), `SELECT count(*),count(record) FROM public.recovery_journal_intents`).Scan(&count, &acknowledged)
			rollbackReadmodelWork(tx)
			if err != nil || count != 1 || acknowledged != 1 {
				t.Fatal("retry did not recover the single durable receipt", count, acknowledged, err)
			}
		})
	}
}

func TestRecoveryMembershipBootstrapConcurrentControllersShareOneFirstIntent(t *testing.T) {
	p, store, journal := newRecoveryMembershipBootstrapFixture(t)
	controller := recoveryMembershipBootstrapper(t, store)
	type result struct {
		record recoveryJournalRecord
		err    error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	for range 2 {
		go func() {
			<-start
			record, err := controller.bindMembershipProfile(context.Background(), p.org)
			results <- result{record, err}
		}()
	}
	close(start)
	var first []byte
	for range 2 {
		select {
		case outcome := <-results:
			wire, _ := json.Marshal(outcome.record)
			if outcome.err != nil || outcome.record.Sequence != 1 || first != nil && !bytes.Equal(first, wire) {
				t.Fatal("concurrent controllers did not recover one original profile", outcome.err)
			}
			first = wire
		case <-time.After(15 * time.Second):
			t.Fatal("concurrent bootstrap failed to join")
		}
	}
	tx, err := store.begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var count int
	err = tx.QueryRow(context.Background(), `SELECT count(*) FROM public.recovery_journal_intents`).Scan(&count)
	rollbackReadmodelWork(tx)
	if err != nil || count != 1 {
		t.Fatal("concurrent bootstrap allocated duplicate first intents", count, err)
	}
	challenge, _ := newRecoveryJournalChallenge()
	if head, err := journal.store.head(context.Background(), challenge); err != nil || head.Sequence != 1 {
		t.Fatal("concurrent bootstrap forked the external binding", err)
	}
}

func TestRecoveryMembershipBootstrapProvenStaleProposalUsesNewDecisionWithoutTransactionAcrossTLS(t *testing.T) {
	p, store, journal := newRecoveryMembershipBootstrapFixture(t)
	cfg := p.admin.Config()
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 1, 0, 0
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	store.pool = pool
	checkConnection := func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		connection, err := pool.Acquire(ctx)
		if err != nil {
			return err
		}
		defer connection.Release()
		var idle int
		if err := connection.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE usename=current_user AND state='idle in transaction'`).Scan(&idle); err != nil {
			return err
		}
		if idle != 0 {
			return errors.New("synthetic bootstrap found a transaction across TLS")
		}
		return nil
	}
	var advanced atomic.Bool
	recoveryMembershipBootstrapFaultClient(t, store, recoveryMembershipBootstrapFaultAuthority{recoveryJournalStore: journal.store, beforeRead: checkConnection, beforeAppend: func(ctx context.Context, event recoveryJournalEnvelope) error {
		if err := checkConnection(ctx); err != nil {
			return err
		}
		if advanced.CompareAndSwap(false, true) {
			prior, err := sealRecoveryJournalFact(journal.master, recoveryJournalEnvelope{Version: 1, Instance: store.instance, EventID: strings.Repeat("8", 32), KeyID: store.keyID, Kind: "revoke_identity"},
				recoveryJournalFact{Version: 1, Organization: p.org, TargetType: "device", Target: p.device})
			if err != nil {
				return err
			}
			if _, err := journal.store.append(ctx, prior); err != nil {
				return err
			}
		}
		return nil
	}})
	record, err := recoveryMembershipBootstrapper(t, store).bindMembershipProfile(context.Background(), p.org)
	if err != nil || record.Sequence != 2 || record.Envelope.ExpectedSequence != 1 {
		t.Fatal("proven stale profile proposal did not use the new verified predecessor", err)
	}
	tx, err := store.begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var intents, rejected, accepted int
	if err := tx.QueryRow(context.Background(), `SELECT count(*),count(r.event_id),count(i.record) FROM public.recovery_journal_intents i
 LEFT JOIN public.recovery_journal_profile_rejections r USING(instance,event_id)`).Scan(&intents, &rejected, &accepted); err != nil || intents != 2 || rejected != 1 || accepted != 1 {
		t.Fatal("stale decision was rebased, lost or falsely accepted", intents, rejected, accepted, err)
	}
}

func TestRecoveryMembershipBootstrapAdmitsCompatibleBackupAndRefusesForeignOrCoveredMissingBinding(t *testing.T) {
	for _, damage := range []string{"compatible_backup_before_intent", "foreign_epoch", "covered_missing_binding"} {
		t.Run(damage, func(t *testing.T) {
			p, store, journal := newRecoveryMembershipBootstrapFixture(t)
			fact := recoveryMembershipProfileFact(t, p)
			if damage == "foreign_epoch" {
				fact.Profile = "22222222-2222-4222-8222-222222222222"
			}
			event, err := sealRecoveryJournalFact(journal.master, recoveryJournalEnvelope{Version: 1, Instance: store.instance, EventID: strings.Repeat("7", 32), KeyID: store.keyID, Kind: "membership_profile", ExpectedHash: recoveryJournalRootHash}, fact)
			if err != nil {
				t.Fatal(err)
			}
			accepted, err := journal.store.append(context.Background(), event)
			if err != nil {
				t.Fatal(err)
			}
			if damage == "covered_missing_binding" {
				hash, err := verifyRecoveryJournalRecord(journal.store.publicKeys[accepted.SigningKey], accepted.SigningKey, store.instance, 1, accepted.Previous, accepted)
				if err != nil {
					t.Fatal(err)
				}
				tx, err := store.begin(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				_, err = tx.Exec(context.Background(), `UPDATE public.recovery_journal_checkpoint SET sequence=1,record_hash=decode($1,'hex')`, hash)
				if err != nil {
					rollbackReadmodelWork(tx)
					t.Fatal(err)
				}
				if err := tx.Commit(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			record, err := recoveryMembershipBootstrapper(t, store).bindMembershipProfile(context.Background(), p.org)
			if damage == "compatible_backup_before_intent" {
				if err != nil || record.Sequence != 1 {
					t.Fatal("compatible backup could not recover the external receipt without a local intent", err)
				}
			} else if err == nil || record.Sequence != 0 {
				t.Fatal("incompatible restored profile was accepted", damage, err)
			}
			tx, err := store.begin(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var count int
			var blocked bool
			err = tx.QueryRow(context.Background(), `SELECT blocked,(SELECT count(*) FROM public.recovery_journal_intents) FROM public.recovery_journal_checkpoint WHERE singleton`).Scan(&blocked, &count)
			rollbackReadmodelWork(tx)
			if err != nil || !blocked || count != 0 {
				t.Fatal("incompatible restore was repaired or a replacement binding was proposed", blocked, count, err)
			}
		})
	}
}

func TestRecoveryMembershipBootstrapContinuousContentionStopsAfterThreeImmutableProposals(t *testing.T) {
	p, store, journal := newRecoveryMembershipBootstrapFixture(t)
	var attempts atomic.Int32
	recoveryMembershipBootstrapFaultClient(t, store, recoveryMembershipBootstrapFaultAuthority{recoveryJournalStore: journal.store, beforeAppend: func(ctx context.Context, event recoveryJournalEnvelope) error {
		n := attempts.Add(1)
		prior, err := sealRecoveryJournalFact(journal.master, recoveryJournalEnvelope{Version: 1, Instance: store.instance, EventID: fmt.Sprintf("%032x", n+100), KeyID: store.keyID, Kind: "revoke_identity"},
			recoveryJournalFact{Version: 1, Organization: p.org, TargetType: "device", Target: p.device})
		if err != nil {
			return err
		}
		_, err = journal.store.append(ctx, prior)
		return err
	}})
	if record, err := recoveryMembershipBootstrapper(t, store).bindMembershipProfile(context.Background(), p.org); !errors.Is(err, errRecoveryJournalHeadChanged) || record.Sequence != 0 || attempts.Load() != 3 {
		t.Fatal("bootstrap exceeded its decision budget or falsely acknowledged contention", attempts.Load(), err)
	}
	tx, err := store.begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var intents, rejected, accepted int
	if err := tx.QueryRow(context.Background(), `SELECT count(*),count(r.event_id),count(i.record) FROM public.recovery_journal_intents i
 LEFT JOIN public.recovery_journal_profile_rejections r USING(instance,event_id)`).Scan(&intents, &rejected, &accepted); err != nil || intents != 3 || rejected != 3 || accepted != 0 {
		t.Fatal("bounded contention lost its immutable negative evidence", intents, rejected, accepted, err)
	}
}

func TestRecoveryMembershipBootstrapNewBootDuringAppendInvalidatesControllerButPreservesReceipt(t *testing.T) {
	p, store, journal := newRecoveryMembershipBootstrapFixture(t)
	var changed atomic.Bool
	recoveryMembershipBootstrapFaultClient(t, store, recoveryMembershipBootstrapFaultAuthority{recoveryJournalStore: journal.store, beforeAppend: func(ctx context.Context, event recoveryJournalEnvelope) error {
		if changed.CompareAndSwap(false, true) {
			if _, err := journal.store.append(ctx, event); err != nil {
				return err
			}
			tx, err := store.begin(ctx)
			if err != nil {
				return err
			}
			defer rollbackReadmodelWork(tx)
			if _, err := tx.Exec(ctx, `UPDATE public.recovery_journal_checkpoint SET boot=$1`, strings.Repeat("b", 32)); err != nil {
				return err
			}
			return tx.Commit(ctx)
		}
		return nil
	}})
	controller := recoveryMembershipBootstrapper(t, store)
	if record, err := controller.bindMembershipProfile(context.Background(), p.org); err == nil || record.Sequence != 0 {
		t.Fatal("a superseded controller reported success", err)
	}
	if record, err := controller.bindMembershipProfile(context.Background(), p.org); err != nil || record.Sequence != 1 {
		t.Fatal("new boot could not recover the already accepted immutable profile", err)
	}
}

func TestRecoveryMembershipBootstrapUnsafeLocalStateCannotPublishProfile(t *testing.T) {
	p, store, _ := newRecoveryMembershipBootstrapFixture(t)
	controller := recoveryMembershipBootstrapper(t, store)
	update := func(statement string) {
		t.Helper()
		tx, err := store.begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if _, err := tx.Exec(context.Background(), statement, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	update(`UPDATE public.recovery_journal_checkpoint SET blocked=false`)
	if _, err := controller.bindMembershipProfile(context.Background(), p.org); err == nil {
		t.Fatal("bootstrap ran while application traffic was admitted")
	}
	update(`UPDATE public.recovery_journal_checkpoint SET blocked=true`)
	update(`ALTER TABLE public.memberships DISABLE TRIGGER membership_recovery_generation`)
	if _, err := controller.bindMembershipProfile(context.Background(), p.org); err == nil {
		t.Fatal("bootstrap repaired or used a disabled generation guard")
	}
	update(`ALTER TABLE public.memberships ENABLE ALWAYS TRIGGER membership_recovery_generation`)
	for _, organization := range []string{"image/png", "99999999-9999-4999-8999-999999999999"} {
		if _, err := controller.bindMembershipProfile(context.Background(), organization); err == nil {
			t.Fatal("malformed or foreign organization started profile binding")
		}
	}
	sender := *store
	sender.sender = true
	if _, err := recoveryMembershipBootstrapper(t, &sender).bindMembershipProfile(context.Background(), p.org); err == nil {
		t.Fatal("keyless sender took over profile bootstrap")
	}
	update(`ALTER TABLE public.recovery_journal_checkpoint DROP CONSTRAINT recovery_journal_checkpoint_boot_check;
 ALTER TABLE public.recovery_journal_checkpoint ADD CONSTRAINT recovery_journal_checkpoint_boot_check CHECK(length(boot)<=32);
 UPDATE public.recovery_journal_checkpoint SET boot=''`)
	record, damagedErr := controller.bindMembershipProfile(context.Background(), p.org)
	update(`UPDATE public.recovery_journal_checkpoint SET boot=repeat('0',32);
 ALTER TABLE public.recovery_journal_checkpoint DROP CONSTRAINT recovery_journal_checkpoint_boot_check;
 ALTER TABLE public.recovery_journal_checkpoint ADD CONSTRAINT recovery_journal_checkpoint_boot_check CHECK(boot ~ '^[0-9a-f]{32}$')`)
	if damagedErr == nil || record.Sequence != 0 {
		t.Fatal("bootstrap admitted a weakened boot constraint and noncanonical fence marker", damagedErr)
	}
	tx, err := store.begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var count int
	if err := tx.QueryRow(context.Background(), `SELECT count(*) FROM public.recovery_journal_intents`).Scan(&count); err != nil || count != 0 {
		t.Fatal("unsafe bootstrap left a profile proposal", count, err)
	}
}

func recoveryMembershipBootstrapper(t *testing.T, store *recoveryJournalIntentStore) recoveryMembershipProfileBootstrapper {
	t.Helper()
	controller, ok := any(store).(recoveryMembershipProfileBootstrapper)
	if !ok {
		t.Fatal("membership profile bootstrap controller is unavailable")
	}
	return controller
}

func newRecoveryMembershipBootstrapFixture(t *testing.T) (*projectionFixture, *recoveryJournalIntentStore, *recoveryJournalStorageFixture) {
	t.Helper()
	p, store, journal, _ := newRecoveryJournalIntentFixture(t, false)
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, journal.store, tlsFixture)
	client, err := newRecoveryJournalClient(service.URL, store.instance, journal.store.signingKey, journal.store.publicKeys, tlsFixture.client, tlsFixture.roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.http.CloseIdleConnections)
	store.client = client
	return p, store, journal
}

func TestRecoveryMembershipBootstrapBindsOnceWithoutOpeningTrafficOrAdvancingCheckpoint(t *testing.T) {
	p, store, journal := newRecoveryMembershipBootstrapFixture(t)
	controller := recoveryMembershipBootstrapper(t, store)
	fact := recoveryMembershipProfileFact(t, p)
	var first []byte
	for range 2 {
		record, err := controller.bindMembershipProfile(context.Background(), p.org)
		if err != nil || record.Sequence != 1 || record.Envelope.Kind != "membership_profile" {
			t.Fatal("first binding did not return an accepted immutable profile", err)
		}
		opened, err := openRecoveryJournalFact(store.decryptionKeys[record.Envelope.KeyID], record.Envelope)
		wire, _ := json.Marshal(record)
		if err != nil || opened != fact || first != nil && !bytes.Equal(first, wire) {
			t.Fatal("bootstrap replaced the profile or failed to recover its exact receipt", err)
		}
		first = wire
	}
	tx, err := store.begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var blocked bool
	var cursor, bindings, intents int
	if err := tx.QueryRow(context.Background(), `SELECT blocked,sequence,(SELECT count(*) FROM public.recovery_membership_binding),
 (SELECT count(*) FROM public.recovery_journal_intents) FROM public.recovery_journal_checkpoint WHERE singleton`).Scan(&blocked, &cursor, &bindings, &intents); err != nil || !blocked || cursor != 0 || bindings != 0 || intents != 1 {
		t.Fatal("profile bootstrap performed replay or opened traffic", blocked, cursor, bindings, intents, err)
	}
	rollbackReadmodelWork(tx)
	challenge, _ := newRecoveryJournalChallenge()
	if head, err := journal.store.head(context.Background(), challenge); err != nil || head.Sequence != 1 || head.ProfileSequence != 1 {
		t.Fatal("idempotent bootstrap allocated another profile", err)
	}
}
