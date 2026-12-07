package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func recoveryJournalMembershipProfileEvent(t *testing.T, f *recoveryJournalStorageFixture, id string, sequence uint64, previous string) recoveryJournalEnvelope {
	t.Helper()
	event, err := sealRecoveryJournalEvent(f.master, recoveryJournalEnvelope{Version: 1, Instance: f.store.instance,
		EventID: id, KeyID: strings.Repeat("3", 32), Kind: "membership_profile", ExpectedSequence: sequence, ExpectedHash: previous},
		[]byte(`{"v":1,"organization":"11111111-1111-4111-8111-111111111111","target_type":"membership_protocol","profile":"22222222-2222-4222-8222-222222222222"}`))
	if err != nil {
		t.Fatal("membership profile binding is not supported", err)
	}
	return event
}

func recoveryJournalMembershipRawInsert(t *testing.T, f *recoveryJournalStorageFixture, record recoveryJournalRecord) error {
	t.Helper()
	record.Signature = nil
	wire, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	record.Signature = ed25519.Sign(f.store.privateKey, append([]byte("milvago/recovery/record/v1\x00"), wire...))
	wire, err = json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(append([]byte("milvago/recovery/hash/v1\x00"), wire...))
	tx, err := f.store.begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	_, err = tx.Exec(context.Background(), `INSERT INTO public.recovery_journal_records(instance,sequence,event_id,signing_key,record,record_hash)
 VALUES($1,$2,$3,$4,$5,$6)`, f.store.instance, record.Sequence, record.Envelope.EventID, record.SigningKey, wire, hash[:])
	return err
}

func TestRecoveryJournalMembershipProfileCannotBeUnconditionalOrRebound(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	ctx := context.Background()
	event := recoveryJournalMembershipProfileEvent(t, f, strings.Repeat("2", 32), 0, recoveryJournalRootHash)
	first, err := f.store.append(ctx, event)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := verifyRecoveryJournalRecord(f.store.publicKeys[first.SigningKey], first.SigningKey, f.store.instance, 1, recoveryJournalRootHash, first)
	if err != nil {
		t.Fatal(err)
	}
	next := recoveryJournalMembershipProfileEvent(t, f, strings.Repeat("3", 32), 1, hash)
	if record, err := f.store.append(ctx, next); !errors.Is(err, errRecoveryJournalConflict) || record.Sequence != 0 {
		t.Fatal("a second authorized decision replaced the unique profile", err)
	}
	for name, candidate := range map[string]recoveryJournalEnvelope{"second": next, "unconditional": next} {
		if name == "unconditional" {
			candidate.ExpectedSequence, candidate.ExpectedHash = 0, ""
			if candidate.valid() {
				t.Fatal("profile metadata allowed an unconditional binding")
			}
		}
		err := recoveryJournalMembershipRawInsert(t, f, recoveryJournalRecord{Envelope: candidate, SigningKey: f.store.signingKey, Sequence: 2, Previous: hash})
		var postgres *pgconn.PgError
		want := "23505"
		if name == "unconditional" {
			want = "23514"
		}
		if !errors.As(err, &postgres) || postgres.Code != want {
			t.Fatal("direct restricted INSERT bypassed profile uniqueness or expected history", name, err)
		}
	}
	if retried, err := f.store.append(ctx, event); err != nil || retried.Sequence != 1 || !bytes.Equal(retried.Signature, first.Signature) {
		t.Fatal("profile retry lost its original receipt", err)
	}
}

func TestRecoveryJournalMembershipProfileHTTPReturnsOnlyItsHeadBoundReceipt(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, f.store, tlsFixture)
	client, err := newRecoveryJournalClient(service.URL, f.store.instance, f.store.signingKey, f.store.publicKeys, tlsFixture.client, tlsFixture.roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.http.CloseIdleConnections)
	ctx := context.Background()
	head, err := client.head(ctx, 0, recoveryJournalRootHash)
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := client.membershipProfile(ctx, head); err != nil || found {
		t.Fatal("empty journal invented a profile binding", found, err)
	}
	event := recoveryJournalMembershipProfileEvent(t, f, strings.Repeat("2", 32), 0, recoveryJournalRootHash)
	accepted, err := client.append(ctx, event)
	if err != nil {
		t.Fatal(err)
	}
	head, err = client.head(ctx, 0, recoveryJournalRootHash)
	if err != nil || head.ProfileSequence != 1 {
		t.Fatal("signed HTTP head lost its profile", err)
	}
	profile, found, err := client.membershipProfile(ctx, head)
	wanted, _ := json.Marshal(accepted)
	actual, _ := json.Marshal(profile)
	if err != nil || !found || !bytes.Equal(wanted, actual) {
		t.Fatal("bounded profile read returned another receipt", found, err)
	}
	for _, changed := range []recoveryJournalHead{func() recoveryJournalHead { h := head; h.ProfileHash = strings.Repeat("a", 64); return h }(),
		func() recoveryJournalHead { h := head; h.ProfileSequence, h.ProfileHash = 0, ""; return h }()} {
		if _, found, err := client.membershipProfile(ctx, changed); err == nil || found {
			t.Fatal("changed or stripped head binding was trusted", found, err)
		}
	}
	if _, err := f.store.membershipProfile(ctx, 2, head.ProfileHash); err == nil {
		t.Fatal("profile read accepted an unrelated cursor")
	}
}

func TestRecoveryJournalMembershipProfileHeadKeepsLegacyWireAndRejectsMalformedPointers(t *testing.T) {
	_, private, _ := recoveryJournalTestRecord(t)
	now := time.Now()
	head, err := signRecoveryJournalHead(private, strings.Repeat("4", 32), strings.Repeat("1", 32), 1, strings.Repeat("a", 64), strings.Repeat("b", 64), now)
	if err != nil {
		t.Fatal(err)
	}
	legacy, _ := json.Marshal(struct {
		Version    int    `json:"v"`
		Instance   string `json:"instance"`
		SigningKey string `json:"signing_key"`
		Sequence   uint64 `json:"sequence"`
		Hash       string `json:"hash"`
		Challenge  string `json:"challenge"`
		Issued     int64  `json:"issued"`
		Expires    int64  `json:"expires"`
		Signature  []byte `json:"signature,omitempty"`
	}{head.Version, head.Instance, head.SigningKey, head.Sequence, head.Hash, head.Challenge, head.Issued, head.Expires, head.Signature})
	wire, _ := json.Marshal(head)
	if !bytes.Equal(wire, legacy) {
		t.Fatal("unbound legacy signed heads changed wire representation")
	}
	for _, profile := range []recoveryJournalReplayCursor{{Sequence: 0, Hash: strings.Repeat("a", 64)}, {Sequence: 1, Hash: ""},
		{Sequence: 1, Hash: recoveryJournalRootHash}, {Sequence: 2, Hash: strings.Repeat("a", 64)}, {Sequence: 1, Hash: "image/png"}} {
		if _, err := signRecoveryJournalHeadWithProfile(private, head.SigningKey, head.Instance, head.Sequence, head.Hash, head.Challenge, now, profile); err == nil {
			t.Fatal("signer accepted an invalid profile pointer", profile)
		}
		changed := head
		changed.ProfileSequence, changed.ProfileHash, changed.Signature = profile.Sequence, profile.Hash, nil
		message, _ := json.Marshal(changed)
		changed.Signature = ed25519.Sign(private, append([]byte("milvago/recovery/head/v1\x00"), message...))
		if err := verifyRecoveryJournalHead(private.Public().(ed25519.PublicKey), head.SigningKey, head.Instance, head.Challenge, 0, recoveryJournalRootHash, changed, now); err == nil {
			t.Fatal("valid signature bypassed profile pointer shape checks")
		}
	}
}

func recoveryMembershipProfileFact(t *testing.T, p *projectionFixture) recoveryJournalFact {
	t.Helper()
	var epoch string
	if err := p.admin.QueryRow(context.Background(), `SELECT epoch::text FROM public.membership_recovery_profile WHERE singleton`).Scan(&epoch); err != nil {
		t.Fatal(err)
	}
	return recoveryJournalFact{Version: 1, Organization: p.org, TargetType: "membership_protocol", Profile: epoch}
}

func TestRecoveryJournalMembershipProfileProducerRecoversLostReceiptWithoutRebinding(t *testing.T) {
	p, store, creator, _ := newRecoveryJournalProducerFixture(t, true)
	ctx := context.Background()
	fact := recoveryMembershipProfileFact(t, p)
	id := strings.Repeat("2", 32)
	tx := recoveryJournalProducerTx(t, p)
	event, err := creator.stageAtHead(ctx, tx, p.org, id, "membership_profile", fact, recoveryJournalReplayCursor{Hash: recoveryJournalRootHash})
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if delivery, err := store.send(ctx, id); err == nil || delivery.Saved || delivery.Record.Sequence != 0 {
		t.Fatal("lost profile receipt was falsely acknowledged", err)
	}
	if delivery, err := store.send(ctx, id); err != nil || !delivery.Saved || delivery.Record.Sequence != 1 || !bytes.Equal(delivery.Record.Envelope.Ciphertext, event.Ciphertext) {
		t.Fatal("profile sender did not recover its exact accepted receipt", err)
	}
	tx = recoveryJournalProducerTx(t, p)
	if _, err := creator.stage(ctx, tx, p.org, strings.Repeat("3", 32), "membership_profile", fact); err == nil {
		t.Fatal("legacy producer bypassed mandatory profile authorization context")
	}
	rollbackReadmodelWork(tx)
	unconditional := event
	unconditional.EventID, unconditional.ExpectedSequence, unconditional.ExpectedHash = strings.Repeat("4", 32), 0, ""
	wire, _ := json.Marshal(unconditional)
	tx = recoveryJournalProducerTx(t, p)
	if _, err := tx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, creator.instance); err != nil {
		t.Fatal(err)
	}
	var saved []byte
	err = tx.QueryRow(ctx, `SELECT public.prepare_recovery_journal_intent($1,$2,$3,$4)`, p.org, creator.instance, unconditional.EventID, wire).Scan(&saved)
	var postgres *pgconn.PgError
	if !errors.As(err, &postgres) || postgres.Code != "22023" {
		t.Fatal("SQL producer accepted an unconditional profile", err)
	}
	rollbackReadmodelWork(tx)
}

func TestRecoveryJournalMembershipProfileReplayBindsAtomicallyAndFencesRestoredMismatch(t *testing.T) {
	for _, damage := range []string{"epoch", "missing_binding"} {
		t.Run(damage, func(t *testing.T) {
			p, store, creator, _ := newRecoveryJournalProducerFixture(t)
			ctx := context.Background()
			fact := recoveryMembershipProfileFact(t, p)
			tx := recoveryJournalProducerTx(t, p)
			id := strings.Repeat("2", 32)
			if _, err := creator.stageAtHead(ctx, tx, p.org, id, "membership_profile", fact, recoveryJournalReplayCursor{Hash: recoveryJournalRootHash}); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if delivery, err := store.send(ctx, id); err != nil || !delivery.Saved {
				t.Fatal(err)
			}
			identities := 0
			target := &recoveryJournalPostgresTarget{pool: p.admin, instance: store.instance, boot: strings.Repeat("5", 32), signingKey: store.client.signingKey,
				publicKeys: store.client.publicKeys, applyFact: applyRecoveryJournalCredentialRevocation, identity: func(context.Context) error { identities++; return nil }}
			replay := &recoveryJournalReplay{source: store.client, target: target, instance: store.instance, signingKey: store.client.signingKey,
				publicKeys: store.client.publicKeys, decryptionKeys: creator.keys}
			if pass, err := replay.batch(ctx, 1); err != nil || !pass.Ready || pass.Applied != 1 || identities != 1 {
				t.Fatal("matching profile receipt did not bind before synthetic identity reconciliation", pass, identities, err)
			}
			// Model an incompatible restore through the isolated fixture owner only.
			if damage == "epoch" {
				t.Cleanup(func() {
					if _, err := p.admin.Exec(context.Background(), `ALTER TABLE public.membership_recovery_profile DISABLE TRIGGER membership_recovery_profile_no_rewrite;
 UPDATE public.membership_recovery_profile SET epoch=$1;
 ALTER TABLE public.membership_recovery_profile ENABLE ALWAYS TRIGGER membership_recovery_profile_no_rewrite`, pgx.QueryExecModeSimpleProtocol, fact.Profile); err != nil {
						t.Error("fixture profile restoration failed", err)
					}
				})
				if _, err := p.admin.Exec(ctx, `ALTER TABLE public.membership_recovery_profile DISABLE TRIGGER membership_recovery_profile_no_rewrite;
 UPDATE public.membership_recovery_profile SET epoch=pg_catalog.gen_random_uuid();
 ALTER TABLE public.membership_recovery_profile ENABLE ALWAYS TRIGGER membership_recovery_profile_no_rewrite`); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := p.admin.Exec(ctx, `DROP TABLE public.recovery_membership_binding`); err != nil {
					t.Fatal(err)
				}
				if err := initializeRecoveryJournalCheckpoint(ctx, p.admin, store.instance); err != nil {
					t.Fatal(err)
				}
			}
			target.boot = strings.Repeat("6", 32)
			if pass, err := replay.batch(ctx, 1); err == nil || pass.Ready || identities != 1 {
				t.Fatal("restored profile mismatch reached identity reconciliation or traffic", pass, identities, err)
			}
			check, err := p.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(check)
			if _, err := check.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, store.instance); err != nil {
				t.Fatal(err)
			}
			var blocked bool
			if err := check.QueryRow(ctx, `SELECT blocked FROM public.recovery_journal_checkpoint WHERE singleton`).Scan(&blocked); err != nil || !blocked {
				t.Fatal("incompatible restored profile left traffic open", blocked, err)
			}
		})
	}
}

func TestRecoveryJournalMembershipProfileCaptureRemainsRestrictedAndCannotBeDisabled(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	ctx := context.Background()
	var safe bool
	if err := f.runtime.QueryRow(ctx, `SELECT NOT has_table_privilege(current_user,'public.recovery_journal_membership_profile','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN')
 AND NOT has_function_privilege(current_user,'public.capture_recovery_journal_membership_profile()','EXECUTE')`).Scan(&safe); err != nil || !safe {
		t.Fatal("journal runtime gained direct profile capture authority", safe, err)
	}
	if _, err := f.owner.Exec(ctx, `ALTER TABLE public.recovery_journal_records DISABLE TRIGGER recovery_journal_profile_capture`); err != nil {
		t.Fatal(err)
	}
	event := recoveryJournalMembershipProfileEvent(t, f, strings.Repeat("2", 32), 0, recoveryJournalRootHash)
	if record, err := f.store.append(ctx, event); err == nil || record.Sequence != 0 {
		t.Fatal("disabled profile capture still published a signed record", err)
	}
	if _, err := f.owner.Exec(ctx, `ALTER TABLE public.recovery_journal_records ENABLE ALWAYS TRIGGER recovery_journal_profile_capture`); err != nil {
		t.Fatal(err)
	}
	if record, err := f.store.append(ctx, event); err != nil || record.Sequence != 1 {
		t.Fatal("restored capture could not accept the unallocated original decision", err)
	}
}

func TestRecoveryJournalMembershipProfileLocalFailureRollsBackBindingAndCheckpoint(t *testing.T) {
	p, store, creator, _ := newRecoveryJournalProducerFixture(t)
	ctx := context.Background()
	fact := recoveryMembershipProfileFact(t, p)
	tx := recoveryJournalProducerTx(t, p)
	id := strings.Repeat("2", 32)
	if _, err := creator.stageAtHead(ctx, tx, p.org, id, "membership_profile", fact, recoveryJournalReplayCursor{Hash: recoveryJournalRootHash}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	delivery, err := store.send(ctx, id)
	if err != nil || !delivery.Saved {
		t.Fatal(err)
	}
	record := delivery.Record
	hash, err := verifyRecoveryJournalRecord(store.client.publicKeys[record.SigningKey], record.SigningKey, store.instance, record.Sequence, record.Previous, record)
	if err != nil {
		t.Fatal(err)
	}
	target := &recoveryJournalPostgresTarget{pool: p.admin, instance: store.instance, boot: strings.Repeat("5", 32), signingKey: store.client.signingKey,
		publicKeys: store.client.publicKeys, applyFact: applyRecoveryJournalCredentialRevocation}
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The isolated owner injects a CHECK failure at the final checkpoint write,
	// after the profile INSERT, without weakening any production role.
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.recovery_journal_checkpoint DROP CONSTRAINT recovery_journal_checkpoint_sequence_check;
 ALTER TABLE public.recovery_journal_checkpoint ADD CONSTRAINT recovery_journal_checkpoint_sequence_check CHECK(sequence=0)`); err != nil {
		t.Fatal(err)
	}
	if err := target.applyRecovery(ctx, cursor, record, hash, fact); err == nil {
		t.Fatal("injected checkpoint failure was ignored")
	}
	check := mustRecoveryCheckpointTransaction(t, target)
	var rows int
	if err := check.QueryRow(ctx, `SELECT count(*) FROM public.recovery_membership_binding`).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("checkpoint failure committed a standalone profile binding", rows, err)
	}
	if again, err := target.cursor(ctx, check); err != nil || again != cursor {
		t.Fatal("profile failure advanced its checkpoint", again, err)
	}
	rollbackReadmodelWork(check)
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.recovery_journal_checkpoint DROP CONSTRAINT recovery_journal_checkpoint_sequence_check;
 ALTER TABLE public.recovery_journal_checkpoint ADD CONSTRAINT recovery_journal_checkpoint_sequence_check CHECK(sequence>=0)`); err != nil {
		t.Fatal(err)
	}
	if err := target.applyRecovery(ctx, cursor, record, hash, fact); err != nil {
		t.Fatal("exact accepted profile could not resume after local rollback", err)
	}
	runtimeTx := recoveryJournalProducerTx(t, p)
	var safe bool
	if err := runtimeTx.QueryRow(ctx, `SELECT NOT has_table_privilege(current_user,'public.recovery_membership_binding','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN')`).Scan(&safe); err != nil || !safe {
		t.Fatal("application runtime gained private binding authority", safe, err)
	}
	rollbackReadmodelWork(runtimeTx)
}

func TestRecoveryJournalMembershipProfilePayloadRejectsUnrelatedAndMalformedFields(t *testing.T) {
	fact := recoveryJournalFact{Version: 1, Organization: "11111111-1111-4111-8111-111111111111", TargetType: "membership_protocol", Profile: "22222222-2222-4222-8222-222222222222"}
	if !fact.valid("membership_profile") {
		t.Fatal("canonical membership profile fact was rejected")
	}
	for _, mutate := range []func(*recoveryJournalFact){
		func(f *recoveryJournalFact) { f.Profile = "image/png" },
		func(f *recoveryJournalFact) { f.Profile = "00000000-0000-0000-0000-000000000000" },
		func(f *recoveryJournalFact) { f.Profile = "" },
		func(f *recoveryJournalFact) { f.Target = f.Organization },
		func(f *recoveryJournalFact) { f.TargetType = "allow_access" },
		func(f *recoveryJournalFact) { f.FloorMicros = 1 },
		func(f *recoveryJournalFact) { f.Cutover = f.Organization },
	} {
		changed := fact
		mutate(&changed)
		if changed.valid("membership_profile") {
			t.Fatal("unrelated or malformed field became a profile binding")
		}
	}
	for _, kind := range []string{"revoke_identity", "retention_floor", "erase_subject", "admission_floor", "receipt_cutover"} {
		if fact.valid(kind) {
			t.Fatal("membership profile was accepted as another operation", kind)
		}
	}
}

func TestRecoveryJournalMembershipProfileBindingAppearsInFreshHead(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	ctx := context.Background()
	event := recoveryJournalMembershipProfileEvent(t, f, strings.Repeat("2", 32), 0, recoveryJournalRootHash)
	record, err := f.store.append(ctx, event)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := verifyRecoveryJournalRecord(f.store.publicKeys[record.SigningKey], record.SigningKey, f.store.instance, 1, recoveryJournalRootHash, record)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := newRecoveryJournalChallenge()
	if err != nil {
		t.Fatal(err)
	}
	head, err := f.store.head(ctx, challenge)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := json.Marshal(head)
	var profile struct {
		Sequence uint64 `json:"profile_sequence"`
		Hash     string `json:"profile_hash"`
	}
	if err := json.Unmarshal(wire, &profile); err != nil || profile.Sequence != 1 || profile.Hash != digest {
		t.Fatal("fresh signed head omitted the unique membership profile binding", profile.Sequence, err)
	}
}
