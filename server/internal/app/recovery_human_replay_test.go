package app

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

type recoveryHumanReplayPreparer interface {
	prepareRecoveryHumanGenesis(context.Context, recoveryJournalHead, recoveryJournalRecord) error
}

func recoveryHumanReplayPrepare(t *testing.T, target *recoveryJournalPostgresTarget, head recoveryJournalHead, record recoveryJournalRecord) error {
	t.Helper()
	preparer, ok := any(target).(recoveryHumanReplayPreparer)
	if !ok {
		t.Fatal("bounded encrypted human replay is unavailable")
	}
	return preparer.prepareRecoveryHumanGenesis(context.Background(), head, record)
}

func recoveryHumanReplayFixture(t *testing.T, principals int, beforeSnapshot ...func(*projectionFixture)) (*projectionFixture, *recoveryJournalIntentStore, *recoveryJournalPostgresTarget, recoveryJournalHead, []recoveryJournalRecord) {
	t.Helper()
	ctx := context.Background()
	p, store, _ := newRecoveryMembershipBootstrapFixture(t)
	if principals > 0 {
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.users(subject,email,display_name)
 SELECT 'synthetic-replay-'||i,'synthetic-replay-'||i||'@example.invalid','Synthetic replay principal'
 FROM generate_series(1,$1::integer) i`, principals); err != nil {
			t.Fatal(err)
		}
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.memberships(organization_id,user_id,role)
 SELECT $1,id,'viewer' FROM public.users WHERE subject LIKE 'synthetic-replay-%'`, p.org); err != nil {
			t.Fatal(err)
		}
	}
	for _, seed := range beforeSnapshot {
		seed(p)
	}
	profile, err := store.bindMembershipProfile(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := store.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var boot string
	err = tx.QueryRow(ctx, `SELECT boot FROM public.recovery_journal_checkpoint WHERE singleton`).Scan(&boot)
	rollbackReadmodelWork(tx)
	if err != nil {
		t.Fatal(err)
	}
	graph, err := store.snapshotHumanGraph(ctx, boot)
	if err != nil {
		t.Fatal(err)
	}
	fact := recoveryHumanGenesisFactForTest(t, graph)
	chunks, err := chunkRecoveryHumanGraph(graph)
	if err != nil {
		t.Fatal(err)
	}
	records := []recoveryJournalRecord{profile}
	for index, chunk := range chunks {
		id := recoveryHumanGenesisPartIDForTest(t, fact, store.instance, index)
		if _, err := store.stage(ctx, id, "human_graph_chunk", recoveryHumanChunkTestFact(t, graph.Root, chunk)); err != nil {
			t.Fatal(err)
		}
		delivery, err := store.send(ctx, id)
		if err != nil || !delivery.Saved {
			t.Fatal(err)
		}
		records = append(records, delivery.Record)
	}
	head, err := store.client.head(ctx, 0, recoveryJournalRootHash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.stageHumanGenesis(ctx, strings.Repeat("b", 32), boot, fact, recoveryJournalReplayCursor{Sequence: head.Sequence, Hash: head.Hash}); err != nil {
		t.Fatal(err)
	}
	delivery, err := store.send(ctx, strings.Repeat("b", 32))
	if err != nil || !delivery.Saved {
		t.Fatal(err)
	}
	records = append(records, delivery.Record)
	head, err = store.client.head(ctx, 0, recoveryJournalRootHash)
	if err != nil {
		t.Fatal(err)
	}
	target := &recoveryJournalPostgresTarget{pool: p.admin, instance: store.instance, boot: strings.Repeat("5", 32),
		signingKey: store.client.signingKey, publicKeys: store.client.publicKeys, erasureKeys: store.decryptionKeys,
		applyFact: applyRecoveryJournalCredentialRevocation, identity: func(context.Context) error { t.Error("incomplete human recovery reached identity"); return nil }}
	return p, store, target, head, records
}

func recoveryHumanReplayApply(t *testing.T, target *recoveryJournalPostgresTarget, cursor recoveryJournalReplayCursor, record recoveryJournalRecord) (recoveryJournalReplayCursor, error) {
	t.Helper()
	digest, err := verifyRecoveryJournalRecord(target.publicKeys[record.SigningKey], record.SigningKey, target.instance, record.Sequence, cursor.Hash, record)
	if err != nil {
		t.Fatal(err)
	}
	fact, err := openRecoveryJournalFact(target.erasureKeys[record.Envelope.KeyID], record.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	err = target.applyRecovery(context.Background(), cursor, record, digest, fact)
	if err != nil {
		return cursor, err
	}
	return recoveryJournalReplayCursor{Sequence: record.Sequence, Hash: digest}, nil
}

func TestRecoveryHumanReplayCachesEncryptedFragmentsAcrossBootsWithoutApplyingRights(t *testing.T) {
	p, store, target, head, records := recoveryHumanReplayFixture(t, 8000)
	ctx := context.Background()
	if len(records) <= 34 {
		t.Fatal("fixture does not span multiple cache windows")
	}
	if _, err := target.beginRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	if err := recoveryHumanReplayPrepare(t, target, head, records[len(records)-1]); err != nil {
		t.Fatal(err)
	}
	beforeGraph, err := store.snapshotHumanGraph(ctx, target.boot)
	if err != nil {
		t.Fatal(err)
	}
	before, err := encodeRecoveryHumanGraph(beforeGraph)
	if err != nil {
		t.Fatal(err)
	}
	replay := &recoveryJournalReplay{source: store.client, target: target, instance: target.instance,
		signingKey: target.signingKey, publicKeys: target.publicKeys, decryptionKeys: target.erasureKeys}
	var pass recoveryJournalReplayPass
	applied := 0
	for attempt := 0; attempt < 32; attempt++ {
		pass, err = replay.batch(ctx, 8)
		applied += pass.Applied
		if err != nil || pass.Ready {
			break
		}
	}
	if err == nil || pass.Ready || applied != len(records)-1 || pass.Cursor.Sequence != head.GenesisSequence-1 {
		t.Fatal("fragments were not cached before the unfinished graph application fence", pass, err)
	}
	tx := mustRecoveryCheckpointTransaction(t, target)
	var count int
	var cipherOnly, blocked bool
	if err := tx.QueryRow(ctx, `SELECT count(*),bool_and(position(convert_to('synthetic-replay-','UTF8') IN record)=0)
 FROM public.recovery_human_replay_cache WHERE instance=$1`, target.instance).Scan(&count, &cipherOnly); err != nil || count != len(records)-1 || !cipherOnly {
		t.Fatal("cache lost a signed ciphertext or stored the plaintext graph", count, cipherOnly, err)
	}
	if err := tx.QueryRow(ctx, `SELECT blocked AND identity_verified_at IS NULL AND head IS NULL FROM public.recovery_journal_checkpoint WHERE singleton`).Scan(&blocked); err != nil || !blocked {
		t.Fatal("fragment replay opened traffic", err)
	}
	rollbackReadmodelWork(tx)
	target.boot = strings.Repeat("6", 32)
	pass, err = replay.batch(ctx, 1)
	if err == nil || pass.Ready || pass.Applied != 0 || pass.Cursor.Sequence != head.GenesisSequence-1 {
		t.Fatal("a new boot lost its exact encrypted replay position", pass, err)
	}
	var memberships int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.memberships WHERE organization_id=$1`, p.org).Scan(&memberships); err != nil || memberships < 8000 {
		t.Fatal("fragment caching changed human authority", memberships, err)
	}
	afterGraph, err := store.snapshotHumanGraph(ctx, target.boot)
	if err != nil {
		t.Fatal(err)
	}
	after, err := encodeRecoveryHumanGraph(afterGraph)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("fragment caching changed the exact human graph", err)
	}
	t.Logf("HUMAN-REPLAY-CACHE parts=%d principals_added=8000 blocked=true", len(records)-2)
}

func TestRecoveryHumanReplayCheckpointFailureRollsBackItsCiphertextAndResumesExactly(t *testing.T) {
	p, _, target, head, records := recoveryHumanReplayFixture(t, 0)
	ctx := context.Background()
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := recoveryHumanReplayPrepare(t, target, head, records[len(records)-1]); err != nil {
		t.Fatal(err)
	}
	cursor, err = recoveryHumanReplayApply(t, target, cursor, records[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.recovery_journal_checkpoint DROP CONSTRAINT recovery_journal_checkpoint_sequence_check;
 ALTER TABLE public.recovery_journal_checkpoint ADD CONSTRAINT recovery_journal_checkpoint_sequence_check CHECK(sequence<=1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := recoveryHumanReplayApply(t, target, cursor, records[1]); err == nil {
		t.Fatal("injected final checkpoint failure was ignored")
	}
	tx := mustRecoveryCheckpointTransaction(t, target)
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.recovery_human_replay_cache WHERE part>=0`).Scan(&count); err != nil || count != 0 {
		t.Fatal("checkpoint failure committed a standalone fragment", count, err)
	}
	if saved, err := target.cursor(ctx, tx); err != nil || saved != cursor {
		t.Fatal("checkpoint failure advanced replay", saved, err)
	}
	rollbackReadmodelWork(tx)
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.recovery_journal_checkpoint DROP CONSTRAINT recovery_journal_checkpoint_sequence_check;
 ALTER TABLE public.recovery_journal_checkpoint ADD CONSTRAINT recovery_journal_checkpoint_sequence_check CHECK(sequence>=0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := recoveryHumanReplayApply(t, target, cursor, records[1]); err != nil {
		t.Fatal("exact accepted ciphertext could not resume", err)
	}
}

func TestRecoveryHumanReplayRejectsSubstitutionMissingKeysAndAuthorityDrift(t *testing.T) {
	p, _, target, head, records := recoveryHumanReplayFixture(t, 0)
	ctx := context.Background()
	if _, err := target.beginRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	genesis := records[len(records)-1]
	keys := target.erasureKeys
	target.erasureKeys = nil
	if err := recoveryHumanReplayPrepare(t, target, head, genesis); err == nil {
		t.Fatal("missing graph decryption key was accepted")
	}
	target.erasureKeys = keys
	bad := genesis
	bad.Envelope.Ciphertext = bytes.Clone(genesis.Envelope.Ciphertext)
	bad.Envelope.Ciphertext[0] ^= 1
	if err := recoveryHumanReplayPrepare(t, target, head, bad); err == nil {
		t.Fatal("substituted ciphertext was accepted")
	}
	if err := recoveryHumanReplayPrepare(t, target, head, genesis); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{
		`UPDATE public.recovery_human_replay_cache SET sequence=sequence+1`,
		`DELETE FROM public.recovery_human_replay_cache`,
		`TRUNCATE public.recovery_human_replay_cache`,
	} {
		tx := mustRecoveryCheckpointTransaction(t, target)
		_, err := tx.Exec(ctx, mutation)
		rollbackReadmodelWork(tx)
		if err == nil {
			t.Fatal("owner rewrote immutable replay evidence", mutation)
		}
	}
	tx := recoveryJournalProducerTx(t, p)
	var safe bool
	err := tx.QueryRow(ctx, `SELECT NOT has_table_privilege(current_user,'public.recovery_human_replay_cache','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN')`).Scan(&safe)
	rollbackReadmodelWork(tx)
	if err != nil || !safe {
		t.Fatal("runtime gained human replay authority", err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.recovery_human_replay_cache DISABLE TRIGGER recovery_human_replay_cache_no_rewrite`); err != nil {
		t.Fatal(err)
	}
	if _, err := target.beginRecovery(ctx); err == nil {
		t.Fatal("disabled evidence guard was accepted")
	}
	if err := initializeRecoveryJournalCheckpoint(ctx, p.admin, target.instance); err == nil {
		t.Fatal("migration repaired a disabled evidence guard")
	}
	var disabled bool
	if err := p.admin.QueryRow(ctx, `SELECT tgenabled='D' FROM pg_trigger WHERE tgrelid='public.recovery_human_replay_cache'::regclass AND tgname='recovery_human_replay_cache_no_rewrite'`).Scan(&disabled); err != nil || !disabled {
		t.Fatal("validation changed the disabled guard", err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.recovery_human_replay_cache ENABLE ALWAYS TRIGGER recovery_human_replay_cache_no_rewrite`); err != nil {
		t.Fatal(err)
	}
	// Bounds are enforced in SQL even for the private owner.
	for _, part := range []int{-2, 2048} {
		tx := mustRecoveryCheckpointTransaction(t, target)
		wire, _ := json.Marshal(genesis)
		_, err := tx.Exec(ctx, `INSERT INTO public.recovery_human_replay_cache(instance,part,sequence,record,record_hash) VALUES($1,$2,$3,$4,$5)`, target.instance, part, genesis.Sequence, wire, bytes.Repeat([]byte{1}, 32))
		rollbackReadmodelWork(tx)
		if err == nil {
			t.Fatal("unbounded fragment position was accepted", part)
		}
	}
}

func TestRecoveryHumanReplayRefusesChunkWithoutAcceptedGenesisBeforeAnyCallback(t *testing.T) {
	_, _, target, _, records := recoveryHumanReplayFixture(t, 0)
	ctx := context.Background()
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cursor, err = recoveryHumanReplayApply(t, target, cursor, records[0])
	if err != nil {
		t.Fatal(err)
	}
	called := false
	target.applyFact = func(context.Context, pgx.Tx, recoveryJournalRecord, recoveryJournalFact) error {
		called = true
		return nil
	}
	if _, err := recoveryHumanReplayApply(t, target, cursor, records[1]); err == nil || called {
		t.Fatal("a fragment without its accepted complete genesis reached a callback", called, err)
	}
}
