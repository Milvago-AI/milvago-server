package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed recovery_journal_profile_rejection_v1.sql
var recoveryDispositionLegacyTestSQL string

type conditionalDispositionStore interface {
	resolveConditionalIntent(context.Context, string) (recoveryJournalIntentDelivery, error)
	saveConditionalRejection(context.Context, recoveryJournalEnvelope, []byte) error
}

func requireConditionalDisposition(t *testing.T, store *recoveryJournalIntentStore) conditionalDispositionStore {
	t.Helper()
	value, ok := any(store).(conditionalDispositionStore)
	if !ok {
		t.Fatal("durable conditional disposition is unavailable")
	}
	return value
}

func conditionalDispositionFixture(t *testing.T) (*projectionFixture, *recoveryJournalIntentStore, *recoveryJournalIntentCreator, *recoveryJournalStorageFixture, recoveryJournalFact) {
	t.Helper()
	requireConditionalDisposition(t, &recoveryJournalIntentStore{})
	p, store, journal, fact := newRecoveryJournalIntentFixture(t, false)
	_, _, creator, _ := recoveryJournalProducerOnFixture(t, p, store, fact)
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, journal.store, tlsFixture)
	store.client = conditionalDecisionClient(t, journal, service, tlsFixture)
	return p, store, creator, journal, fact
}

func stageConditionalDisposition(t *testing.T, p *projectionFixture, creator *recoveryJournalIntentCreator, id string, fact recoveryJournalFact, head recoveryJournalReplayCursor) recoveryJournalEnvelope {
	t.Helper()
	tx := recoveryJournalProducerTx(t, p)
	event, err := creator.stageAtHead(context.Background(), tx, p.org, id, "revoke_identity", fact, head)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	return event
}

func readConditionalDisposition(t *testing.T, p *projectionFixture, store *recoveryJournalIntentStore, id string) ([]byte, []byte, []byte) {
	t.Helper()
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, store.instance); err != nil {
		t.Fatal(err)
	}
	var envelope, receipt, proof []byte
	if err = tx.QueryRow(ctx, `SELECT i.envelope,i.record,r.evidence FROM public.recovery_journal_intents i LEFT JOIN public.recovery_journal_profile_rejections r USING(instance,event_id) WHERE i.instance=$1 AND i.event_id=$2`, store.instance, id).Scan(&envelope, &receipt, &proof); err != nil {
		t.Fatal(err)
	}
	return envelope, receipt, proof
}

type dispositionOffline struct{ calls atomic.Int32 }

func (transport *dispositionOffline) RoundTrip(*http.Request) (*http.Response, error) {
	transport.calls.Add(1)
	return nil, io.ErrUnexpectedEOF
}

func TestRecoveryJournalConditionalDispositionSurvivesRestartRotationAndUnblocksRestrictedSender(t *testing.T) {
	p, store, creator, journal, fact := conditionalDispositionFixture(t)
	ctx := context.Background()
	event := stageConditionalDisposition(t, p, creator, strings.Repeat("2", 32), fact, recoveryJournalReplayCursor{Hash: recoveryJournalRootHash})
	if _, err := journal.store.append(ctx, journal.event(t, strings.Repeat("8", 32))); err != nil {
		t.Fatal(err)
	}
	result, err := requireConditionalDisposition(t, store).resolveConditionalIntent(ctx, event.EventID)
	if err != nil || !result.Rejected || result.Saved || result.Record.Sequence != 0 {
		t.Fatal("unaccepted proposal did not retain its durable refusal", err)
	}
	original, receipt, proof := readConditionalDisposition(t, p, store, event.EventID)
	if receipt != nil || len(proof) == 0 {
		t.Fatal("negative result became an acceptance receipt")
	}
	var packet struct {
		Conditional conditionalRejectionTestWire `json:"conditional"`
	}
	if err = decodeRecoveryJournalJSON(proof, &packet); err != nil {
		t.Fatal("stored proof lost its explicit format", err)
	}
	wire, _ := json.Marshal(packet.Conditional)
	assertConditionalRejection(t, store.client, event, wire)
	offline := &dispositionOffline{}
	clientCopy := *store.client
	httpCopy := *store.client.http
	httpCopy.Transport = offline
	clientCopy.http = &httpCopy
	oldSigner := clientCopy.signingKey
	clientCopy.signingKey = strings.Repeat("9", 32)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{47}, ed25519.SeedSize))
	clientCopy.publicKeys = map[string]ed25519.PublicKey{oldSigner: store.client.publicKeys[oldSigner], clientCopy.signingKey: key.Public().(ed25519.PublicKey)}
	restarted := *store
	restarted.client = &clientCopy
	restarted.keyID = strings.Repeat("a", 32)
	restarted.decryptionKeys = map[string][]byte{store.keyID: store.decryptionKeys[store.keyID], restarted.keyID: bytes.Repeat([]byte{31}, 32)}
	for range 2 {
		result, err = requireConditionalDisposition(t, &restarted).resolveConditionalIntent(ctx, event.EventID)
		if err != nil || !result.Rejected || result.Saved {
			t.Fatal("restart lost its historical verified disposition", err)
		}
	}
	if offline.calls.Load() != 0 {
		t.Fatal("persisted refusal needed another network decision")
	}
	after, receipt, afterProof := readConditionalDisposition(t, p, store, event.EventID)
	if !bytes.Equal(after, original) || !bytes.Equal(afterProof, proof) || receipt != nil {
		t.Fatal("resume rewrote the first intent or negative proof")
	}
	pool, _ := newRestrictedRecoverySenderFixture(t, p)
	sender := restarted
	sender.pool = pool
	sender.sender = true
	sender.keyID = ""
	sender.decryptionKeys = nil
	if result, err = sender.send(ctx, event.EventID); err != nil || !result.Rejected || result.Saved {
		t.Fatal("restricted reader could not confirm the owner-recorded disposition", err)
	}
	if offline.calls.Load() != 0 {
		t.Fatal("restricted sender contacted the journal for a terminal disposition")
	}
	sender.client = store.client
	later := strings.Repeat("3", 32)
	if _, err = store.stage(ctx, later, "revoke_identity", fact); err != nil {
		t.Fatal(err)
	}
	if progress, err := sender.deliverOldest(ctx); err != nil || !progress {
		t.Fatal("owner-resolved proposal blocked a later restrictive intent", err)
	}
	if progress, err := sender.deliverOldest(ctx); err != nil || progress {
		t.Fatal("resolved proposal remained active", err)
	}
	t.Log("CONDITIONAL-DISPOSITION immutable=true restart_offline=true historical_signer=true encryption_rotation=true restricted_sender_unblocked=true")
}

func dispositionSenderSQL(t *testing.T, sender *recoveryJournalIntentStore, sql string, args ...any) error {
	t.Helper()
	tx, err := sender.begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	_, err = tx.Exec(context.Background(), sql, args...)
	return err
}

func TestRecoveryJournalConditionalDispositionRequiresOwnerAndExactAuthenticatedProposal(t *testing.T) {
	p, store, creator, journal, fact := conditionalDispositionFixture(t)
	ctx := context.Background()
	event := stageConditionalDisposition(t, p, creator, strings.Repeat("2", 32), fact, recoveryJournalReplayCursor{Hash: recoveryJournalRootHash})
	if _, err := journal.store.append(ctx, journal.event(t, strings.Repeat("8", 32))); err != nil {
		t.Fatal(err)
	}
	_, proof, err := requireConditionalDecision(t, store.client).resolveConditional(ctx, event)
	if err != nil || len(proof) == 0 {
		t.Fatal(err)
	}
	var packet conditionalRejectionTestWire
	if err = decodeRecoveryJournalJSON(proof, &packet); err != nil {
		t.Fatal(err)
	}
	pool, _ := newRestrictedRecoverySenderFixture(t, p)
	sender := *store
	sender.pool = pool
	sender.sender = true
	sender.keyID = ""
	sender.decryptionKeys = nil
	envelope, _ := json.Marshal(event)
	digest := sha256.Sum256(envelope)
	evidence, _ := json.Marshal(struct {
		Conditional conditionalRejectionTestWire `json:"conditional"`
	}{packet})
	err = dispositionSenderSQL(t, &sender, `INSERT INTO public.recovery_journal_profile_rejections(instance,event_id,envelope_hash,evidence) VALUES($1,$2,$3,$4)`, store.instance, event.EventID, digest[:], evidence)
	var postgres *pgconn.PgError
	if !errors.As(err, &postgres) || postgres.Code != "42501" {
		t.Fatal("restricted sender created a general authority disposition", err)
	}
	if err = requireConditionalDisposition(t, &sender).saveConditionalRejection(ctx, event, proof); err == nil {
		t.Fatal("sender helper acquired owner disposition authority")
	}
	for name, change := range map[string]func(*conditionalRejectionTestWire){
		"signature":      func(p *conditionalRejectionTestWire) { p.Signature = bytes.Clone(p.Signature); p.Signature[0] ^= 1 },
		"ciphertext":     func(p *conditionalRejectionTestWire) { p.EnvelopeHash = strings.Repeat("f", 64) },
		"other proposal": func(p *conditionalRejectionTestWire) { p.EventID = strings.Repeat("f", 32) },
		"other instance": func(p *conditionalRejectionTestWire) { p.Instance = strings.Repeat("f", 32) },
		"signed expired": func(p *conditionalRejectionTestWire) {
			p.Issued = time.Now().Add(-time.Minute).Unix()
			p.Expires = p.Issued + 5
			p.Signature = nil
			unsigned, _ := json.Marshal(p)
			p.Signature = ed25519.Sign(journal.store.privateKey, append([]byte("milvago/recovery/conditional-rejection/v1\x00"), unsigned...))
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, fresh, err := requireConditionalDecision(t, store.client).resolveConditional(ctx, event)
			if err != nil {
				t.Fatal(err)
			}
			var bad conditionalRejectionTestWire
			if err = decodeRecoveryJournalJSON(fresh, &bad); err != nil {
				t.Fatal(err)
			}
			change(&bad)
			wire, _ := json.Marshal(bad)
			if err := requireConditionalDisposition(t, store).saveConditionalRejection(ctx, event, wire); err == nil {
				t.Fatal("unverified proof disposed a proposal")
			}
			_, receipt, stored := readConditionalDisposition(t, p, store, event.EventID)
			if receipt != nil || stored != nil {
				t.Fatal("failed verification wrote a disposition")
			}
		})
	}
	poisoned := stageConditionalDisposition(t, p, creator, strings.Repeat("3", 32), fact, recoveryJournalReplayCursor{Hash: recoveryJournalRootHash})
	forged := recoveryJournalRecord{Envelope: poisoned, SigningKey: journal.store.signingKey, Sequence: 1, Previous: recoveryJournalRootHash, Signature: make([]byte, ed25519.SignatureSize)}
	forgedWire, _ := json.Marshal(forged)
	forgedHash := sha256.Sum256(append([]byte("milvago/recovery/hash/v1\x00"), forgedWire...))
	func() {
		tx, err := sender.begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if _, err = tx.Exec(ctx, `UPDATE public.recovery_journal_intents SET record=$3,record_hash=$4,sequence=1 WHERE instance=$1 AND event_id=$2`, store.instance, poisoned.EventID, forgedWire, forgedHash[:]); err != nil {
			t.Fatal("could not inject the sender-controlled receipt fixture", err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}()
	if result, err := requireConditionalDisposition(t, store).resolveConditionalIntent(ctx, poisoned.EventID); err == nil || result.Record.Sequence != 0 || result.Saved || result.Rejected {
		t.Fatal("unverified SQL receipt was exposed as authenticated acceptance")
	}
	_, proof, err = requireConditionalDecision(t, store.client).resolveConditional(ctx, event)
	if err != nil {
		t.Fatal(err)
	}
	if err = requireConditionalDisposition(t, store).saveConditionalRejection(ctx, event, proof); err != nil {
		t.Fatal("valid active-signer proof was not persisted", err)
	}
	var exposed bool
	if err = p.admin.QueryRow(ctx, `SELECT has_table_privilege($1,'public.recovery_journal_profile_rejections','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')`, p.a.config.RuntimeRole).Scan(&exposed); err != nil || exposed {
		t.Fatal("API runtime gained proof storage privileges", err)
	}
	t.Log("CONDITIONAL-DISPOSITION owner_only=true sender_cannot_forge_disposition=true exact_ciphertext=true bad_and_expired_signatures_refused=true")
}

func TestRecoveryJournalConditionalDispositionAtomicCommitLostReplyAndAcceptanceWins(t *testing.T) {
	p, store, creator, journal, fact := conditionalDispositionFixture(t)
	ctx := context.Background()
	event := stageConditionalDisposition(t, p, creator, strings.Repeat("2", 32), fact, recoveryJournalReplayCursor{Hash: recoveryJournalRootHash})
	copyClient := *store.client
	copyHTTP := *store.client.http
	copyHTTP.Transport = &conditionalDecisionLostReply{transport: store.client.http.Transport}
	copyClient.http = &copyHTTP
	lost := *store
	lost.client = &copyClient
	if result, err := requireConditionalDisposition(t, &lost).resolveConditionalIntent(ctx, event.EventID); err == nil || result.Saved || result.Rejected || result.Record.Sequence != 0 {
		t.Fatal("lost response invented a local decision")
	}
	if _, receipt, proof := readConditionalDisposition(t, p, store, event.EventID); receipt != nil || proof != nil {
		t.Fatal("lost acknowledgement changed local disposition")
	}
	advance, err := journal.store.append(ctx, journal.event(t, strings.Repeat("8", 32)))
	if err != nil || advance.Sequence != 2 {
		t.Fatal("lost acceptance was not retained externally", err)
	}
	result, err := requireConditionalDisposition(t, &lost).resolveConditionalIntent(ctx, event.EventID)
	if err != nil || !result.Saved || result.Rejected || result.Record.Sequence != 1 {
		t.Fatal("accepted first receipt lost priority over a stale predecessor", err)
	}
	digest, err := verifyRecoveryJournalRecord(store.client.publicKeys[advance.SigningKey], advance.SigningKey, store.instance, advance.Sequence, advance.Previous, advance)
	if err != nil {
		t.Fatal(err)
	}
	stale := stageConditionalDisposition(t, p, creator, strings.Repeat("3", 32), fact, recoveryJournalReplayCursor{Sequence: 2, Hash: digest})
	if _, err = journal.store.append(ctx, journal.event(t, strings.Repeat("9", 32))); err != nil {
		t.Fatal(err)
	}
	cfg := p.admin.Config()
	cfg.MaxConns = 1
	tracer := &conditionalDecisionCancel{operation: "commit"}
	cfg.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	fault := *store
	fault.pool = pool
	if result, err := requireConditionalDisposition(t, &fault).resolveConditionalIntent(ctx, stale.EventID); err == nil || result.Saved || result.Rejected || result.Record.Sequence != 0 {
		t.Fatal("failed local commit acknowledged a durable rejection")
	}
	if tracer.calls.Load() != 1 {
		t.Fatal("fault did not reach disposition commit", tracer.calls.Load())
	}
	if _, receipt, proof := readConditionalDisposition(t, p, store, stale.EventID); receipt != nil || proof != nil {
		t.Fatal("failed disposition commit left a receipt or rejection")
	}
	if result, err = requireConditionalDisposition(t, store).resolveConditionalIntent(ctx, stale.EventID); err != nil || !result.Rejected || result.Saved {
		t.Fatal("retry did not persist the first verified negative decision", err)
	}
	// The restricted role must not attach even a syntactically signed counterfeit
	// after disposition. Its authority is delivery, never undoing a verified refusal.
	senderPool, _ := newRestrictedRecoverySenderFixture(t, p)
	sender := *store
	sender.pool = senderPool
	sender.sender = true
	sender.keyID = ""
	sender.decryptionKeys = nil
	fake, err := signRecoveryJournalRecord(journal.store.privateKey, recoveryJournalRecord{Envelope: stale, SigningKey: journal.store.signingKey, Sequence: 3, Previous: digest})
	if err != nil {
		t.Fatal(err)
	}
	fakeHash, err := verifyRecoveryJournalRecord(store.client.publicKeys[fake.SigningKey], fake.SigningKey, store.instance, 3, digest, fake)
	if err != nil {
		t.Fatal(err)
	}
	fakeWire, _ := json.Marshal(fake)
	hash, _ := hex.DecodeString(fakeHash)
	err = dispositionSenderSQL(t, &sender, `UPDATE public.recovery_journal_intents SET record=$3,record_hash=$4,sequence=$5 WHERE instance=$1 AND event_id=$2`, store.instance, stale.EventID, fakeWire, hash, fake.Sequence)
	var postgres *pgconn.PgError
	if !errors.As(err, &postgres) || postgres.Code != "42501" {
		t.Fatal("restricted SQL acknowledged a disposed decision", err)
	}
	if _, receipt, proof := readConditionalDisposition(t, p, store, stale.EventID); receipt != nil || proof == nil {
		t.Fatal("counterfeit acknowledgement overwrote disposition")
	}
	t.Log("CONDITIONAL-DISPOSITION no_transaction_across_reply_loss=true acceptance_wins=true local_commit_atomic=true raw_sender_cannot_ack_rejected=true")
}

func replaceDispositionFunction(t *testing.T, p *projectionFixture, body string) {
	t.Helper()
	_, err := p.admin.Exec(context.Background(), `CREATE OR REPLACE FUNCTION public.require_recovery_profile_rejection() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $rejection$`+body+`$rejection$`)
	if err != nil {
		t.Fatal(err)
	}
}

func dispositionFunctionBody(t *testing.T, p *projectionFixture) string {
	t.Helper()
	var body string
	if err := p.admin.QueryRow(context.Background(), `SELECT prosrc FROM pg_proc WHERE oid='public.require_recovery_profile_rejection()'::regprocedure`).Scan(&body); err != nil {
		t.Fatal(err)
	}
	return body
}

func weakenDispositionEvidenceCheck(t *testing.T, p *projectionFixture) {
	t.Helper()
	var name string
	if err := p.admin.QueryRow(context.Background(), `SELECT conname FROM pg_constraint WHERE conrelid='public.recovery_journal_profile_rejections'::regclass AND contype='c' AND pg_get_expr(conbin,conrelid) LIKE '%octet_length(evidence)%'`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := p.admin.Exec(context.Background(), `ALTER TABLE public.recovery_journal_profile_rejections DROP CONSTRAINT `+quoted+`;ALTER TABLE public.recovery_journal_profile_rejections ADD CONSTRAINT `+quoted+` CHECK(octet_length(evidence)>0)`); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryJournalConditionalDispositionMigratesOnlyExactLegacyWithoutChangingProofs(t *testing.T) {
	p, store, creator, journal, _ := conditionalDispositionFixture(t)
	ctx := context.Background()
	event := recoveryStageProfileProposal(t, p, creator, strings.Repeat("2", 32))
	record, err := journal.store.append(ctx, journal.event(t, strings.Repeat("8", 32)))
	if err != nil {
		t.Fatal(err)
	}
	hash, err := verifyRecoveryJournalRecord(store.client.publicKeys[record.SigningKey], record.SigningKey, store.instance, 1, record.Previous, record)
	if err != nil {
		t.Fatal(err)
	}
	head, err := signRecoveryJournalHead(journal.store.privateKey, journal.store.signingKey, store.instance, 1, hash, strings.Repeat("a", 64), time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	proof, _ := json.Marshal(recoveryJournalProfileRejection{Head: head})
	envelope, _ := json.Marshal(event)
	digest := sha256.Sum256(envelope)
	tx, err := store.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `INSERT INTO public.recovery_journal_profile_rejections(instance,event_id,envelope_hash,evidence) VALUES($1,$2,$3,$4)`, store.instance, event.EventID, digest[:], proof); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	legacy, err := membershipRecoveryFunctionBody(recoveryDispositionLegacyTestSQL, "$rejection$")
	if err != nil {
		t.Fatal(err)
	}
	replaceDispositionFunction(t, p, legacy)
	for range 2 {
		if err = initializeRecoveryJournalIntents(ctx, p.admin, store.instance); err != nil {
			t.Fatal("known legacy disposition did not migrate/resume", err)
		}
	}
	current := dispositionFunctionBody(t, p)
	if current == legacy {
		t.Fatal("legacy function was silently kept as current authority")
	}
	after, receipt, evidence := readConditionalDisposition(t, p, store, event.EventID)
	if !bytes.Equal(after, envelope) || receipt != nil || !bytes.Equal(evidence, proof) {
		t.Fatal("migration rewrote an immutable historical proof or intent")
	}
	if result, err := store.send(ctx, event.EventID); err != nil || !result.Rejected {
		t.Fatal("historical legacy proof no longer verifies", err)
	}
	unknown := current + "\n-- synthetic unknown contract\n"
	replaceDispositionFunction(t, p, unknown)
	if err = initializeRecoveryJournalIntents(ctx, p.admin, store.instance); err == nil {
		t.Fatal("unknown disposition body was repaired implicitly")
	}
	if dispositionFunctionBody(t, p) != unknown {
		t.Fatal("failed migration changed an unknown guard")
	}
	replaceDispositionFunction(t, p, legacy)
	weakenDispositionEvidenceCheck(t, p)
	if err = initializeRecoveryJournalIntents(ctx, p.admin, store.instance); err == nil {
		t.Fatal("legacy upgrade accepted weakened evidence bounds")
	}
	if dispositionFunctionBody(t, p) != legacy {
		t.Fatal("failed check validation upgraded the guard")
	}
	t.Log("CONDITIONAL-DISPOSITION exact_legacy_upgrade=true immutable_rows_preserved=true unknown_guard_and_weak_checks_not_repaired=true")
}

func TestRecoveryJournalDispositionReceiptRetryConfirmsWALAndRejectsWeakEvidenceChecks(t *testing.T) {
	t.Run("receipt-retry-is-not-read-only-ack", func(t *testing.T) {
		p, store, _, fact := newRecoveryJournalIntentFixture(t, false)
		ctx := context.Background()
		event, err := store.stage(ctx, strings.Repeat("2", 32), "revoke_identity", fact)
		if err != nil {
			t.Fatal(err)
		}
		delivery, err := store.send(ctx, event.EventID)
		if err != nil || !delivery.Saved {
			t.Fatal(err)
		}
		cfg := p.admin.Config()
		cfg.MaxConns = 1
		tracer := &conditionalDecisionCancel{operation: "wal"}
		cfg.ConnConfig.Tracer = tracer
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		copyStore := *store
		copyStore.pool = pool
		if err = copyStore.saveReceipt(ctx, event, delivery.Record); err == nil {
			t.Fatal("read-only receipt retry claimed durable acknowledgement without WAL confirmation")
		}
		if tracer.calls.Load() != 1 {
			t.Fatal("receipt retry did not reach confirmation WAL", tracer.calls.Load())
		}
		if err = store.saveReceipt(ctx, event, delivery.Record); err != nil {
			t.Fatal("receipt retry did not recover after confirmation failure", err)
		}
	})
	t.Run("read-only-admission-validates-check-expressions", func(t *testing.T) {
		p, store, _, _ := newRecoveryJournalIntentFixture(t, false)
		ctx := context.Background()
		var expressions []string
		if err := p.admin.QueryRow(ctx, `SELECT array_agg(pg_get_expr(conbin,conrelid) ORDER BY conname) FROM pg_constraint WHERE conrelid='public.recovery_journal_profile_rejections'::regclass AND contype='c'`).Scan(&expressions); err != nil {
			t.Fatal(err)
		}
		t.Logf("DISPOSITION-CHECK-EXPRESSIONS %q", expressions)
		weakenDispositionEvidenceCheck(t, p)
		if tx, err := store.begin(ctx); err == nil {
			rollbackReadmodelWork(tx)
			t.Fatal("read-only admission accepted weakened rejection evidence bounds")
		}
	})
}
