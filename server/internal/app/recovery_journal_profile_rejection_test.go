package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestRecoveryJournalMembershipProposalStaleCannotBlockLaterRestrictiveIntent(t *testing.T) {
	p, store, creator, fact := newRecoveryJournalProducerFixture(t)
	ctx := context.Background()
	id := strings.Repeat("2", 32)
	profile := recoveryJournalFact{Version: 1, Organization: p.org, TargetType: "membership_protocol", Profile: "22222222-2222-4222-8222-222222222222"}
	tx := recoveryJournalProducerTx(t, p)
	if _, err := creator.stageAtHead(ctx, tx, p.org, id, "membership_profile", profile, recoveryJournalReplayCursor{Hash: recoveryJournalRootHash}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	prior := strings.Repeat("3", 32)
	if _, err := store.stage(ctx, prior, "revoke_identity", fact); err != nil {
		t.Fatal(err)
	}
	if delivered, err := store.send(ctx, prior); err != nil || !delivered.Saved {
		t.Fatal(err)
	}
	later := strings.Repeat("4", 32)
	if _, err := store.stage(ctx, later, "revoke_identity", fact); err != nil {
		t.Fatal(err)
	}
	if progress, err := store.deliverOldest(ctx); err != nil || !progress {
		t.Fatal("a provably unaccepted profile proposal blocks the durable queue", err)
	}
	if progress, err := store.deliverOldest(ctx); err != nil || !progress {
		t.Fatal("the later restrictive decision was not delivered", err)
	}
	if progress, err := store.deliverOldest(ctx); err != nil || progress {
		t.Fatal("resolved proposal remains active in the queue", progress, err)
	}
	tx = recoveryJournalProducerTx(t, p)
	_, receipt, found, err := creator.status(ctx, tx, p.org, id)
	if err != nil || !found || receipt.Sequence != 0 {
		t.Fatal("rejected proposal was acknowledged or lost", found, err)
	}
	rollbackReadmodelWork(tx)
}

type recoveryJournalProfileAppendFault struct {
	*recoveryJournalStore
	accept bool
}

func (fault recoveryJournalProfileAppendFault) append(ctx context.Context, event recoveryJournalEnvelope) (recoveryJournalRecord, error) {
	if fault.accept {
		if _, err := fault.recoveryJournalStore.append(ctx, event); err != nil {
			return recoveryJournalRecord{}, err
		}
	}
	return recoveryJournalRecord{}, errRecoveryJournalHeadChanged
}

func recoveryProfileFaultClient(t *testing.T, store *recoveryJournalIntentStore, journal *recoveryJournalStorageFixture, accept bool) {
	t.Helper()
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, recoveryJournalProfileAppendFault{journal.store, accept}, tlsFixture)
	client, err := newRecoveryJournalClient(service.URL, store.instance, journal.store.signingKey, journal.store.publicKeys, tlsFixture.client, tlsFixture.roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.http.CloseIdleConnections)
	store.client = client
}

func recoveryStageProfileProposal(t *testing.T, p *projectionFixture, creator *recoveryJournalIntentCreator, id string) recoveryJournalEnvelope {
	t.Helper()
	ctx := context.Background()
	tx := recoveryJournalProducerTx(t, p)
	event, err := creator.stageAtHead(ctx, tx, p.org, id, "membership_profile", recoveryMembershipProfileFact(t, p), recoveryJournalReplayCursor{Hash: recoveryJournalRootHash})
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return event
}

func TestRecoveryJournalMembershipProposalHTTPStatusAloneCannotReject(t *testing.T) {
	p, store, journal, fact := newRecoveryJournalIntentFixture(t, false)
	_, _, creator, _ := recoveryJournalProducerOnFixture(t, p, store, fact)
	recoveryProfileFaultClient(t, store, journal, false)
	id := strings.Repeat("2", 32)
	recoveryStageProfileProposal(t, p, creator, id)
	if delivered, err := store.send(context.Background(), id); err == nil || delivered.Saved || delivered.Rejected || delivered.Record.Sequence != 0 {
		t.Fatal("an HTTP status without signed negative evidence rejected the proposal", delivered, err)
	}
	tx, err := store.begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var count int
	if err := tx.QueryRow(context.Background(), `SELECT count(*) FROM public.recovery_journal_profile_rejections`).Scan(&count); err != nil || count != 0 {
		t.Fatal("unproven rejection was persisted", count, err)
	}
}

func TestRecoveryJournalMembershipProposalAcceptedReceiptWinsOverConflictingHTTPStatus(t *testing.T) {
	p, store, journal, fact := newRecoveryJournalIntentFixture(t, false)
	_, _, creator, _ := recoveryJournalProducerOnFixture(t, p, store, fact)
	recoveryProfileFaultClient(t, store, journal, true)
	id := strings.Repeat("2", 32)
	event := recoveryStageProfileProposal(t, p, creator, id)
	for range 2 {
		delivered, err := store.send(context.Background(), id)
		if err != nil || !delivered.Saved || delivered.Rejected || delivered.Record.Sequence != 1 || !bytes.Equal(delivered.Record.Envelope.Ciphertext, event.Ciphertext) {
			t.Fatal("accepted profile was rejected after a misleading HTTP response", delivered, err)
		}
	}
}

func TestRecoveryJournalMembershipProposalLosingRaceKeepsFirstProofAndCiphertext(t *testing.T) {
	p, store, journal, fact := newRecoveryJournalIntentFixture(t, false)
	_, _, creator, _ := recoveryJournalProducerOnFixture(t, p, store, fact)
	// The real storage exposes the bounded profile receipt endpoint.
	recoveryProfileFaultClient(t, store, journal, false)
	winner := recoveryStageProfileProposal(t, p, creator, strings.Repeat("2", 32))
	loser := recoveryStageProfileProposal(t, p, creator, strings.Repeat("3", 32))
	if _, err := journal.store.append(context.Background(), winner); err != nil {
		t.Fatal(err)
	}
	var first []byte
	for range 2 {
		delivered, err := store.send(context.Background(), loser.EventID)
		if err != nil || !delivered.Rejected || delivered.Saved || delivered.Record.Sequence != 0 {
			t.Fatal("losing proposal lacks a distinct durable rejection", delivered, err)
		}
		tx, err := store.begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var saved, envelope, receipt []byte
		err = tx.QueryRow(context.Background(), `SELECT r.evidence,i.envelope,i.record FROM public.recovery_journal_profile_rejections r
 JOIN public.recovery_journal_intents i USING(instance,event_id) WHERE r.event_id=$1`, loser.EventID).Scan(&saved, &envelope, &receipt)
		rollbackReadmodelWork(tx)
		wanted, _ := json.Marshal(loser)
		if err != nil || receipt != nil || !bytes.Equal(envelope, wanted) || first != nil && !bytes.Equal(first, saved) {
			t.Fatal("retry replaced immutable proposal/proof or invented acceptance", err)
		}
		first = saved
	}
	// An independently accepted winner still recovers its exact receipt.
	if delivered, err := store.send(context.Background(), winner.EventID); err != nil || !delivered.Saved || delivered.Rejected {
		t.Fatal("loser disposition prevented recovery of the accepted winner", err)
	}
}

func TestRecoveryJournalMembershipProposalNegativeProofRejectsTamperingAndAcceptedCandidate(t *testing.T) {
	p, store, journal, fact := newRecoveryJournalIntentFixture(t, false)
	_, _, creator, _ := recoveryJournalProducerOnFixture(t, p, store, fact)
	event := recoveryStageProfileProposal(t, p, creator, strings.Repeat("2", 32))
	accepted, err := journal.store.append(context.Background(), event)
	if err != nil {
		t.Fatal(err)
	}
	head, err := store.client.head(context.Background(), 0, recoveryJournalRootHash)
	if err != nil {
		t.Fatal(err)
	}
	proof := recoveryJournalProfileRejection{Head: head, Profile: &accepted}
	if err := store.client.verifyProfileRejection(event, proof); err == nil {
		t.Fatal("an accepted candidate was classified as rejected")
	}
	other := recoveryStageProfileProposal(t, p, creator, strings.Repeat("3", 32))
	if err := store.client.verifyProfileRejection(other, proof); err != nil {
		t.Fatal("real unique winner does not prove the competing proposal lost", err)
	}
	for _, damage := range []string{"head_signature", "profile_signature", "missing_profile", "another_instance", "other_kind"} {
		t.Run(damage, func(t *testing.T) {
			changed := proof
			record := accepted
			changed.Profile = &record
			candidate := other
			switch damage {
			case "head_signature":
				changed.Head.Hash = strings.Repeat("f", 64)
			case "profile_signature":
				record.Envelope.EventID = strings.Repeat("a", 32)
			case "missing_profile":
				changed.Profile = nil
			case "another_instance":
				candidate.Instance = strings.Repeat("f", 32)
			case "other_kind":
				candidate.Kind = "revoke_identity"
			}
			if err := store.client.verifyProfileRejection(candidate, changed); err == nil {
				t.Fatal("untrusted disposition passed verification")
			}
		})
	}
}

func TestRecoveryJournalMembershipProposalRestrictedSenderCannotRejectOtherDecisionsOrRewriteProof(t *testing.T) {
	p, store, _, fact := newRecoveryJournalIntentFixture(t, false)
	_, _, creator, _ := recoveryJournalProducerOnFixture(t, p, store, fact)
	id := strings.Repeat("2", 32)
	event := recoveryStageProfileProposal(t, p, creator, id)
	prior := strings.Repeat("3", 32)
	if _, err := store.stage(context.Background(), prior, "revoke_identity", fact); err != nil {
		t.Fatal(err)
	}
	if delivered, err := store.send(context.Background(), prior); err != nil || !delivered.Saved {
		t.Fatal(err)
	}
	pool, _ := newRestrictedRecoverySenderFixture(t, p)
	sender := &recoveryJournalIntentStore{pool: pool, instance: store.instance, client: store.client, sender: true}
	if delivered, err := sender.send(context.Background(), id); err != nil || !delivered.Rejected || delivered.Saved {
		t.Fatal("keyless restricted sender could not persist verified disposition", delivered, err)
	}
	for _, statement := range []string{`UPDATE public.recovery_journal_profile_rejections SET evidence=evidence`,
		`DELETE FROM public.recovery_journal_profile_rejections`, `TRUNCATE public.recovery_journal_profile_rejections`} {
		tx, err := store.begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(context.Background(), statement)
		rollbackReadmodelWork(tx)
		var postgres *pgconn.PgError
		if !errors.As(err, &postgres) || postgres.Code != "42501" {
			t.Fatal("even the owner could rewrite/remove disposition evidence", err)
		}
	}
	legacy, err := store.stage(context.Background(), strings.Repeat("4", 32), "revoke_identity", fact)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []recoveryJournalEnvelope{legacy, event} {
		tx, err := sender.begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		wire, _ := json.Marshal(candidate)
		digest := sha256.Sum256(wire)
		if candidate.Kind == "membership_profile" {
			digest[0] ^= 1
		}
		_, err = tx.Exec(context.Background(), `INSERT INTO public.recovery_journal_profile_rejections(instance,event_id,envelope_hash,evidence) VALUES($1,$2,$3,$4)`, store.instance, candidate.EventID, digest[:], []byte(`{}`))
		rollbackReadmodelWork(tx)
		var postgres *pgconn.PgError
		if !errors.As(err, &postgres) || postgres.Code != "23514" {
			t.Fatal("restricted SQL bypassed kind or immutable-envelope restriction", err)
		}
	}
	var readable bool
	if err := p.admin.QueryRow(context.Background(), `SELECT has_table_privilege($1,'public.recovery_journal_profile_rejections','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')`, p.a.config.RuntimeRole).Scan(&readable); err != nil || readable {
		t.Fatal("application runtime gained disposition storage privileges", readable, err)
	}
}

func TestRecoveryJournalMembershipProposalDisabledDispositionGuardIsRefusedWithoutRepair(t *testing.T) {
	p, store, _, _ := newRecoveryJournalIntentFixture(t, false)
	if _, err := p.admin.Exec(context.Background(), `ALTER TABLE public.recovery_journal_profile_rejections DISABLE TRIGGER recovery_profile_rejection_no_rewrite`); err != nil {
		t.Fatal(err)
	}
	if tx, err := store.begin(context.Background()); err == nil {
		rollbackReadmodelWork(tx)
		t.Fatal("sender used damaged rejection storage")
	}
	if err := initializeRecoveryJournalIntents(context.Background(), p.admin, store.instance); err == nil {
		t.Fatal("migration silently repaired damaged disposition guard")
	}
	var disabled bool
	if err := p.admin.QueryRow(context.Background(), `SELECT tgenabled='D' FROM pg_trigger WHERE tgrelid='public.recovery_journal_profile_rejections'::regclass AND tgname='recovery_profile_rejection_no_rewrite'`).Scan(&disabled); err != nil || !disabled {
		t.Fatal("failed migration changed the damaged guard", disabled, err)
	}
}

func TestRecoveryJournalProfileRejectionAdmissionKeepsExactConstraintContract(t *testing.T) {
	p, store, _, _ := newRecoveryJournalIntentFixture(t, false)
	ctx := context.Background()
	for _, item := range []struct {
		name    string
		change  string
		allowed bool
	}{
		{"canonical", "", true},
		{"rename", "RENAME CONSTRAINT %s TO synthetic_rejection_evidence", true},
		{"missing", "DROP CONSTRAINT %s", false},
		{"weaker", "DROP CONSTRAINT %s; ALTER TABLE public.recovery_journal_profile_rejections ADD CONSTRAINT synthetic_rejection_evidence CHECK(octet_length(evidence) BETWEEN 1 AND 65536)", false},
		{"unvalidated", "DROP CONSTRAINT %s; ALTER TABLE public.recovery_journal_profile_rejections ADD CONSTRAINT synthetic_rejection_evidence CHECK(octet_length(evidence) BETWEEN 2 AND 65536) NOT VALID", false},
		{"extra", "ADD CONSTRAINT synthetic_rejection_extra CHECK(true)", false},
	} {
		t.Run(item.name, func(t *testing.T) {
			tx, err := store.begin(ctx)
			if err != nil {
				t.Fatal("canonical contract was not admitted", err)
			}
			defer rollbackReadmodelWork(tx)
			var constraint string
			if err := tx.QueryRow(ctx, `SELECT conname FROM pg_constraint WHERE conrelid='public.recovery_journal_profile_rejections'::regclass AND contype='c' AND pg_get_expr(conbin,conrelid) LIKE '%octet_length(evidence)%'`).Scan(&constraint); err != nil {
				t.Fatal(err)
			}
			if item.change != "" {
				statement := strings.ReplaceAll(item.change, "%s", pgx.Identifier{constraint}.Sanitize())
				if _, err := tx.Exec(ctx, "ALTER TABLE public.recovery_journal_profile_rejections "+statement); err != nil {
					t.Fatal(err)
				}
			}
			err = validateRecoveryJournalProfileRejections(ctx, tx)
			if (err == nil) != item.allowed {
				t.Fatal("constraint admission changed", item.name, item.allowed, err)
			}
		})
	}
	if err := initializeRecoveryJournalIntents(ctx, p.admin, store.instance); err != nil {
		t.Fatal("rolled-back metadata mutations damaged the original contract", err)
	}
}
