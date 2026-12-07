package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

type recoveryHumanGenesisFactory interface {
	genesisFact() (recoveryJournalFact, error)
}
type recoveryHumanGenesisClientReader interface {
	humanGenesis(context.Context, recoveryJournalHead) (recoveryJournalRecord, bool, error)
}

type recoveryHumanGenesisStager interface {
	stageHumanGenesis(context.Context, string, string, recoveryJournalFact, recoveryJournalReplayCursor) (recoveryJournalEnvelope, error)
}

type recoveryHumanGenesisPartNamer interface {
	genesisPartEventID(string, int) (string, error)
}

func recoveryHumanGenesisStagerForTest(t *testing.T, store *recoveryJournalIntentStore) recoveryHumanGenesisStager {
	t.Helper()
	stager, ok := any(store).(recoveryHumanGenesisStager)
	if !ok {
		t.Fatal("complete private genesis staging is unavailable")
	}
	return stager
}

func recoveryHumanGenesisPartIDForTest(t *testing.T, fact recoveryJournalFact, instance string, index int) string {
	t.Helper()
	namer, ok := any(fact).(recoveryHumanGenesisPartNamer)
	if !ok {
		t.Fatal("stable genesis fragment identity is unavailable")
	}
	id, err := namer.genesisPartEventID(instance, index)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func recoveryHumanGenesisFactForTest(t *testing.T, graph recoveryHumanGraph) recoveryJournalFact {
	t.Helper()
	factory, ok := any(graph).(recoveryHumanGenesisFactory)
	if !ok {
		t.Fatal("complete human genesis fact factory is unavailable")
	}
	fact, err := factory.genesisFact()
	if err != nil {
		t.Fatal(err)
	}
	return fact
}

func recoveryHumanGenesisClientForTest(t *testing.T, client *recoveryJournalClient) recoveryHumanGenesisClientReader {
	t.Helper()
	reader, ok := any(client).(recoveryHumanGenesisClientReader)
	if !ok {
		t.Fatal("head-bound human genesis client is unavailable")
	}
	return reader
}

func recoveryHumanGenesisReplaceField(t *testing.T, fact recoveryJournalFact, field string, value any) recoveryJournalFact {
	t.Helper()
	wire, err := json.Marshal(fact)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(wire, &fields); err != nil {
		t.Fatal(err)
	}
	fields[field], err = json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	wire, err = json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	var result recoveryJournalFact
	if err := json.Unmarshal(wire, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func recoveryHumanGenesisHeadFields(t *testing.T, head recoveryJournalHead) (uint64, string) {
	t.Helper()
	wire, err := json.Marshal(head)
	if err != nil {
		t.Fatal(err)
	}
	var fields struct {
		Sequence uint64 `json:"genesis_sequence"`
		Hash     string `json:"genesis_hash"`
	}
	if err := json.Unmarshal(wire, &fields); err != nil {
		t.Fatal(err)
	}
	return fields.Sequence, fields.Hash
}

func recoveryHumanGenesisHeadForTest(t *testing.T, head recoveryJournalHead, key ed25519.PrivateKey, sequence uint64, hash string) recoveryJournalHead {
	t.Helper()
	wire, _ := json.Marshal(head)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(wire, &fields); err != nil {
		t.Fatal(err)
	}
	fields["genesis_sequence"], _ = json.Marshal(sequence)
	fields["genesis_hash"], _ = json.Marshal(hash)
	wire, _ = json.Marshal(fields)
	var result recoveryJournalHead
	if err := json.Unmarshal(wire, &result); err != nil {
		t.Fatal(err)
	}
	result.Signature = nil
	wire, _ = json.Marshal(result)
	result.Signature = ed25519.Sign(key, append([]byte("milvago/recovery/head/v1\x00"), wire...))
	return result
}

func TestRecoveryHumanGenesisTypedManifestRequiresOrderedPredecessorAndRejectsMixedPayloads(t *testing.T) {
	graph := recoveryHumanGraphFixture(8000)
	master := bytes.Repeat([]byte{23}, 32)
	event := recoveryJournalTestEvent()
	event.Kind = "human_genesis"
	event.ExpectedSequence = 1
	event.ExpectedHash = strings.Repeat("a", 64)
	if _, err := sealRecoveryJournalEvent(master, event, []byte(`{}`)); err != nil {
		t.Fatal("human genesis is unavailable in the authenticated journal protocol", err)
	}
	fact := recoveryHumanGenesisFactForTest(t, graph)
	sealed, err := sealRecoveryJournalFact(master, event, fact)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := openRecoveryJournalFact(master, sealed)
	if err != nil || opened != fact {
		t.Fatal("the genesis manifest did not retain its exact encrypted identity", err)
	}
	wire, _ := json.Marshal(fact)
	var outer struct {
		Commit string `json:"graph_commit"`
	}
	if err := json.Unmarshal(wire, &outer); err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Version int    `json:"v"`
		Edition string `json:"edition"`
		Profile string `json:"profile"`
		Root    string `json:"root"`
		Hash    string `json:"hash"`
		Parts   int    `json:"parts"`
	}
	if err := decodeRecoveryJournalJSON([]byte(outer.Commit), &manifest); err != nil {
		t.Fatal("manifest is absent or ambiguous", err)
	}
	canonical, err := encodeRecoveryHumanGraph(graph)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Version != 1 || manifest.Edition != Edition || manifest.Profile != graph.Profile || manifest.Root != graph.Root || manifest.Hash != recoveryHumanGraphDigest(canonical) || manifest.Parts != (len(canonical)+recoveryHumanGraphChunkBytes-1)/recoveryHumanGraphChunkBytes {
		t.Fatal("manifest did not bind the entire canonical graph")
	}
	for _, name := range []string{"missing_predecessor", "zero_predecessor", "malformed_predecessor"} {
		t.Run(name, func(t *testing.T) {
			bad := event
			switch name {
			case "missing_predecessor":
				bad.ExpectedHash = ""
			case "zero_predecessor":
				bad.ExpectedSequence = 0
				bad.ExpectedHash = recoveryJournalRootHash
			case "malformed_predecessor":
				bad.ExpectedHash = strings.Repeat("A", 64)
			}
			if _, err := sealRecoveryJournalFact(master, bad, fact); err == nil {
				t.Fatal("genesis lost its exact ordered predecessor")
			}
		})
	}
	for _, name := range []string{"target", "floor", "cutover", "profile", "organization", "fragment"} {
		t.Run(name, func(t *testing.T) {
			bad := fact
			switch name {
			case "target":
				bad.Target = graph.Root
			case "floor":
				bad.FloorMicros = 1
			case "cutover":
				bad.Cutover = graph.Root
			case "profile":
				bad.Profile = "33333333-3333-4333-8333-333333333333"
			case "organization":
				bad.Organization = "33333333-3333-4333-8333-333333333333"
			case "fragment":
				bad.GraphPart = `{}`
			}
			if _, err := sealRecoveryJournalFact(master, event, bad); err == nil {
				t.Fatal("unrelated or substituted fields entered a genesis fact")
			}
		})
	}
	for name, body := range map[string]string{"image": "image/png", "type": `["image"]`, "whitespace": " " + outer.Commit, "duplicate": outer.Commit[:len(outer.Commit)-1] + `,"v":1}`, "unknown": outer.Commit[:len(outer.Commit)-1] + `,"extra":true}`, "oversized": strings.Repeat("x", recoveryJournalPayloadLimit+1)} {
		t.Run("body_"+name, func(t *testing.T) {
			bad := recoveryHumanGenesisReplaceField(t, fact, "graph_commit", body)
			if _, err := sealRecoveryJournalFact(master, event, bad); err == nil {
				t.Fatal("ambiguous genesis body was accepted")
			}
		})
	}
	for _, name := range []string{"edition", "root", "profile", "hash", "parts_zero", "parts_overflow"} {
		t.Run("manifest_"+name, func(t *testing.T) {
			bad := manifest
			switch name {
			case "edition":
				bad.Edition = "synthetic-foreign"
			case "root":
				bad.Root = "image/png"
			case "profile":
				bad.Profile = bad.Root
			case "hash":
				bad.Hash = strings.Repeat("A", 64)
			case "parts_zero":
				bad.Parts = 0
			case "parts_overflow":
				bad.Parts = recoveryHumanGraphWireLimit/recoveryHumanGraphChunkBytes + 1
			}
			body, _ := json.Marshal(bad)
			candidate := recoveryHumanGenesisReplaceField(t, fact, "graph_commit", string(body))
			if _, err := sealRecoveryJournalFact(master, event, candidate); err == nil {
				t.Fatal("invalid complete-graph manifest was accepted")
			}
		})
	}
	chunksForMixed, err := chunkRecoveryHumanGraph(graph)
	if err != nil {
		t.Fatal(err)
	}
	mixedPart := recoveryHumanChunkTestFact(t, graph.Root, chunksForMixed[0])
	mixedPart = recoveryHumanGenesisReplaceField(t, mixedPart, "graph_commit", outer.Commit)
	partEvent := recoveryJournalTestEvent()
	partEvent.Kind = "human_graph_chunk"
	if _, err := sealRecoveryJournalFact(master, partEvent, mixedPart); err == nil {
		t.Fatal("an otherwise valid fragment accepted a genesis payload")
	}
	if _, err := recoveryHumanJournalChunkFromFact(mixedPart); err == nil {
		t.Fatal("the direct fragment decoder ignored a genesis payload")
	}
	legacy := recoveryJournalFact{Version: 1, Organization: graph.Root, TargetType: "account", Target: graph.Root}
	legacy = recoveryHumanGenesisReplaceField(t, legacy, "graph_commit", outer.Commit)
	legacyEvent := recoveryJournalTestEvent()
	legacyEvent.Kind = "revoke_identity"
	if _, err := sealRecoveryJournalFact(master, legacyEvent, legacy); err == nil {
		t.Fatal("an otherwise valid legacy fact accepted a genesis payload")
	}
}

func TestRecoveryHumanGenesisSignedHeadPointerRejectsSubstitutionAndKeepsLegacyWire(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{17}, ed25519.SeedSize))
	public := key.Public().(ed25519.PublicKey)
	now := time.Now()
	signingKey, instance, challenge := strings.Repeat("4", 32), strings.Repeat("1", 32), strings.Repeat("a", 64)
	head, err := signRecoveryJournalHeadWithProfile(key, signingKey, instance, 3, strings.Repeat("c", 64), challenge, now, recoveryJournalReplayCursor{Sequence: 1, Hash: strings.Repeat("a", 64)})
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := json.Marshal(head)
	if bytes.Contains(wire, []byte("genesis_")) {
		t.Fatal("empty genesis metadata changed legacy head bytes")
	}
	valid := recoveryHumanGenesisHeadForTest(t, head, key, 2, strings.Repeat("b", 64))
	sequence, hash := recoveryHumanGenesisHeadFields(t, valid)
	if sequence != 2 || hash != strings.Repeat("b", 64) {
		t.Fatal("signed human genesis head pointer is unavailable")
	}
	if err := verifyRecoveryJournalHead(public, signingKey, instance, challenge, 0, recoveryJournalRootHash, valid, now); err != nil {
		t.Fatal("valid signed genesis head was refused", err)
	}
	for _, name := range []string{"missing_sequence", "missing_hash", "before_profile", "after_head", "head_hash", "uppercase", "missing_profile"} {
		t.Run(name, func(t *testing.T) {
			seq, digest := uint64(2), strings.Repeat("b", 64)
			base := head
			switch name {
			case "missing_sequence":
				seq = 0
			case "missing_hash":
				digest = ""
			case "before_profile":
				seq = 1
			case "after_head":
				seq = 4
			case "head_hash":
				seq = 3
			case "uppercase":
				digest = strings.Repeat("B", 64)
			case "missing_profile":
				base.ProfileSequence = 0
				base.ProfileHash = ""
			}
			bad := recoveryHumanGenesisHeadForTest(t, base, key, seq, digest)
			if err := verifyRecoveryJournalHead(public, signingKey, instance, challenge, 0, recoveryJournalRootHash, bad, now); err == nil {
				t.Fatal("a signed but incoherent genesis pointer was accepted")
			}
		})
	}
}

func TestRecoveryHumanGenesisStorageCapturesOnceAndHTTPReturnsOnlyHeadBoundReceipt(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	ctx := context.Background()
	graph := recoveryHumanGraphFixture(1)
	fact := recoveryHumanGenesisFactForTest(t, graph)
	if _, err := f.store.append(ctx, f.event(t, strings.Repeat("a", 32))); err != nil {
		t.Fatal(err)
	}
	head, err := f.store.head(ctx, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	event, err := sealRecoveryJournalFact(f.master, recoveryJournalEnvelope{Version: 1, Instance: f.store.instance, EventID: strings.Repeat("b", 32), KeyID: strings.Repeat("3", 32), Kind: "human_genesis", ExpectedSequence: head.Sequence, ExpectedHash: head.Hash}, fact)
	if err != nil {
		t.Fatal(err)
	}
	if record, err := f.store.append(ctx, event); err == nil || record.Sequence != 0 {
		t.Fatal("genesis was accepted without a generation profile", err)
	}
	err = recoveryJournalMembershipRawInsert(t, f, recoveryJournalRecord{Envelope: event, SigningKey: f.store.signingKey, Sequence: 2, Previous: head.Hash})
	var postgres *pgconn.PgError
	if !errors.As(err, &postgres) || postgres.Code != "23514" {
		t.Fatal("direct INSERT bypassed the required generation profile", err)
	}
	if _, err := f.store.append(ctx, recoveryJournalMembershipProfileEvent(t, f, strings.Repeat("2", 32), head.Sequence, head.Hash)); err != nil {
		t.Fatal(err)
	}
	chunks, err := chunkRecoveryHumanGraph(graph)
	if err != nil {
		t.Fatal(err)
	}
	part, err := sealRecoveryJournalFact(f.master, recoveryJournalEnvelope{Version: 1, Instance: f.store.instance, EventID: strings.Repeat("c", 32), KeyID: strings.Repeat("3", 32), Kind: "human_graph_chunk"}, recoveryHumanChunkTestFact(t, graph.Root, chunks[0]))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.append(ctx, part); err != nil {
		t.Fatal(err)
	}
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, f.store, tlsFixture)
	client, err := newRecoveryJournalClient(service.URL, f.store.instance, f.store.signingKey, f.store.publicKeys, tlsFixture.client, tlsFixture.roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.http.CloseIdleConnections)
	reader := recoveryHumanGenesisClientForTest(t, client)
	head, err = client.head(ctx, 0, recoveryJournalRootHash)
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := reader.humanGenesis(ctx, head); err != nil || found {
		t.Fatal("an incomplete graph invented its genesis", err)
	}
	event, err = sealRecoveryJournalFact(f.master, recoveryJournalEnvelope{Version: 1, Instance: f.store.instance, EventID: strings.Repeat("b", 32), KeyID: strings.Repeat("3", 32), Kind: "human_genesis", ExpectedSequence: head.Sequence, ExpectedHash: head.Hash}, fact)
	if err != nil {
		t.Fatal(err)
	}
	first, err := client.append(ctx, event)
	if err != nil || first.Sequence != 4 {
		t.Fatal("ordered complete-graph commit was not accepted", err)
	}
	acceptedHash, err := verifyRecoveryJournalRecord(f.store.publicKeys[first.SigningKey], first.SigningKey, f.store.instance, first.Sequence, first.Previous, first)
	if err != nil {
		t.Fatal(err)
	}
	second := event
	second.EventID = strings.Repeat("d", 32)
	second.ExpectedSequence = 4
	second.ExpectedHash = acceptedHash
	if record, err := f.store.append(ctx, second); !errors.Is(err, errRecoveryJournalConflict) || record.Sequence != 0 {
		t.Fatal("a second genesis replaced the unique accepted graph", err)
	}
	err = recoveryJournalMembershipRawInsert(t, f, recoveryJournalRecord{Envelope: second, SigningKey: f.store.signingKey, Sequence: 5, Previous: acceptedHash})
	if !errors.As(err, &postgres) || postgres.Code != "23505" {
		t.Fatal("direct INSERT bypassed genesis uniqueness", err)
	}
	second.ExpectedSequence = 0
	second.ExpectedHash = ""
	err = recoveryJournalMembershipRawInsert(t, f, recoveryJournalRecord{Envelope: second, SigningKey: f.store.signingKey, Sequence: 5, Previous: acceptedHash})
	if !errors.As(err, &postgres) || postgres.Code != "23514" {
		t.Fatal("direct INSERT admitted an unconditional genesis", err)
	}
	if _, err := f.store.append(ctx, f.event(t, strings.Repeat("e", 32))); err != nil {
		t.Fatal(err)
	}
	retried, err := client.append(ctx, event)
	if err != nil || retried.Sequence != first.Sequence || !bytes.Equal(retried.Signature, first.Signature) {
		t.Fatal("a later head changed the original genesis receipt", err)
	}
	head, err = client.head(ctx, 0, recoveryJournalRootHash)
	if err != nil {
		t.Fatal(err)
	}
	sequence, digest := recoveryHumanGenesisHeadFields(t, head)
	if head.Sequence != 5 || head.ProfileSequence != 2 || sequence != 4 || digest != acceptedHash {
		t.Fatal("signed head did not preserve its unique genesis")
	}
	recovered, found, err := reader.humanGenesis(ctx, head)
	if err != nil || !found || recovered.Sequence != 4 || !bytes.Equal(recovered.Signature, first.Signature) {
		t.Fatal("head-bound RPC lost the immutable genesis receipt", err)
	}
	bad := recoveryHumanGenesisHeadForTest(t, head, f.store.privateKey, 4, strings.Repeat("f", 64))
	if _, found, err := reader.humanGenesis(ctx, bad); err == nil || found {
		t.Fatal("a substituted head pointer returned another receipt")
	}
	tx, err := f.store.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var safe bool
	err = tx.QueryRow(ctx, `SELECT has_table_privilege(current_user,'public.recovery_journal_human_genesis','SELECT')
 AND NOT has_table_privilege(current_user,'public.recovery_journal_human_genesis','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
 AND NOT has_function_privilege(current_user,'public.capture_recovery_journal_human_genesis()','EXECUTE')`).Scan(&safe)
	rollbackReadmodelWork(tx)
	if err != nil || !safe {
		t.Fatal("genesis capture became runtime-writable", err)
	}
	if _, err := f.owner.Exec(ctx, `ALTER TABLE public.recovery_journal_records DISABLE TRIGGER recovery_journal_genesis_capture`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := f.owner.Exec(ctx, `ALTER TABLE public.recovery_journal_records ENABLE ALWAYS TRIGGER recovery_journal_genesis_capture`); err != nil {
			t.Error(err)
		}
	}()
	if _, err := f.store.head(ctx, strings.Repeat("a", 64)); err == nil {
		t.Fatal("a disabled genesis capture could still sign an authoritative head")
	}
	var disabled bool
	if err := f.owner.QueryRow(ctx, `SELECT tgenabled='D' FROM pg_trigger WHERE tgrelid='public.recovery_journal_records'::regclass AND tgname='recovery_journal_genesis_capture'`).Scan(&disabled); err != nil || !disabled {
		t.Fatal("catalog validation silently repaired the disabled capture", err)
	}
}

func TestRecoveryHumanGenesisPrivatePublicationCannotOpenTrafficOrBecomeRuntimeGrant(t *testing.T) {
	p, store, _ := newRecoveryMembershipBootstrapFixture(t)
	ctx := context.Background()
	var initialUsers int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.users`).Scan(&initialUsers); err != nil || initialUsers >= 8000 {
		t.Fatal("invalid synthetic principal fixture", err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.users(subject,email,display_name)
 SELECT 'synthetic-genesis-user-'||i,'synthetic-genesis-'||i||'@example.invalid','Synthetic genesis principal'
 FROM generate_series(1,$1::integer) i`, 8000-initialUsers); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.memberships(organization_id,user_id,role)
 SELECT $1,id,'viewer' FROM public.users WHERE subject LIKE 'synthetic-genesis-user-%'`, p.org); err != nil {
		t.Fatal(err)
	}
	_, _, creator, _ := recoveryJournalProducerOnFixture(t, p, store, recoveryMembershipProfileFact(t, p))
	if _, err := store.bindMembershipProfile(ctx, p.org); err != nil {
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
	if err != nil || len(graph.Principals) != 8000 || len(graph.Memberships) != 8000 || len(chunks) <= 32 {
		t.Fatal("the synthetic complete graph did not span multiple proof windows", err)
	}
	t.Logf("HUMAN-GENESIS-PROOF-WINDOWS parts=%d principals=%d memberships=%d", len(chunks), len(graph.Principals), len(graph.Memberships))
	part := recoveryHumanChunkTestFact(t, graph.Root, chunks[0])
	partID := recoveryHumanGenesisPartIDForTest(t, fact, store.instance, 0)
	stager := recoveryHumanGenesisStagerForTest(t, store)
	beforeParts, err := store.client.head(ctx, 0, recoveryJournalRootHash)
	if err != nil {
		t.Fatal(err)
	}
	beforeExpected := recoveryJournalReplayCursor{Sequence: beforeParts.Sequence, Hash: beforeParts.Hash}
	if _, err := stager.stageHumanGenesis(ctx, strings.Repeat("b", 32), boot, fact, beforeExpected); err == nil {
		t.Fatal("genesis was staged without its fragment intents")
	}
	if _, err := store.stage(ctx, partID, "human_graph_chunk", part); err != nil {
		t.Fatal(err)
	}
	if _, err := stager.stageHumanGenesis(ctx, strings.Repeat("b", 32), boot, fact, beforeExpected); err == nil {
		t.Fatal("genesis was staged before its fragments were durably accepted")
	}
	for index, chunk := range chunks {
		id := recoveryHumanGenesisPartIDForTest(t, fact, store.instance, index)
		if index > 0 {
			part := recoveryHumanChunkTestFact(t, graph.Root, chunk)
			if _, err := store.stage(ctx, id, "human_graph_chunk", part); err != nil {
				t.Fatal(err)
			}
		}
		if index == len(chunks)-1 {
			continue
		}
		if delivery, err := store.send(ctx, id); err != nil || !delivery.Saved {
			t.Fatal("fragment delivery failed", index, err)
		}
	}
	missingLast, err := store.client.head(ctx, 0, recoveryJournalRootHash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stager.stageHumanGenesis(ctx, strings.Repeat("b", 32), boot, fact, recoveryJournalReplayCursor{Sequence: missingLast.Sequence, Hash: missingLast.Hash}); err == nil {
		t.Fatal("genesis ignored an unaccepted fragment in a later proof window")
	}
	lastID := recoveryHumanGenesisPartIDForTest(t, fact, store.instance, len(chunks)-1)
	if delivery, err := store.send(ctx, lastID); err != nil || !delivery.Saved {
		t.Fatal("last fragment delivery failed", err)
	}
	head, err := store.client.head(ctx, 0, recoveryJournalRootHash)
	if err != nil {
		t.Fatal(err)
	}
	expected := recoveryJournalReplayCursor{Sequence: head.Sequence, Hash: head.Hash}
	runtimeTx := recoveryJournalProducerTx(t, p)
	_, err = creator.stageAtHead(ctx, runtimeTx, p.org, strings.Repeat("6", 32), "human_genesis", fact, expected)
	if !errors.Is(err, errRecoveryJournalEvidence) {
		t.Fatal("runtime producer did not refuse the private genesis", err)
	}
	rollbackReadmodelWork(runtimeTx)
	rawTx := recoveryJournalProducerTx(t, p)
	if _, err := rawTx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, store.instance); err != nil {
		t.Fatal(err)
	}
	candidate, err := sealRecoveryJournalFact(creator.keys[creator.keyID], recoveryJournalEnvelope{Version: 1, Instance: store.instance, EventID: strings.Repeat("6", 32), KeyID: creator.keyID, Kind: "human_genesis", ExpectedSequence: expected.Sequence, ExpectedHash: expected.Hash}, fact)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := json.Marshal(candidate)
	var saved []byte
	err = rawTx.QueryRow(ctx, `SELECT public.prepare_recovery_journal_intent($1,$2,$3,$4)`, p.org, store.instance, candidate.EventID, wire).Scan(&saved)
	var postgres *pgconn.PgError
	if !errors.As(err, &postgres) || postgres.Code != "22023" {
		t.Fatal("runtime SQL could reserve a permissive genesis", err)
	}
	rollbackReadmodelWork(rawTx)
	if _, err := stager.stageHumanGenesis(ctx, strings.Repeat("b", 32), boot, fact, beforeExpected); err == nil {
		t.Fatal("genesis was staged against a predecessor before its accepted fragments")
	}
	first, err := stager.stageHumanGenesis(ctx, strings.Repeat("b", 32), boot, fact, expected)
	if err != nil {
		t.Fatal(err)
	}
	store.keyID = strings.Repeat("9", 32)
	store.decryptionKeys[store.keyID] = bytes.Repeat([]byte{45}, 32)
	retried, err := stager.stageHumanGenesis(ctx, strings.Repeat("b", 32), boot, fact, expected)
	if err != nil || first.KeyID != retried.KeyID || first.ExpectedSequence != retried.ExpectedSequence || first.ExpectedHash != retried.ExpectedHash || !bytes.Equal(first.Ciphertext, retried.Ciphertext) {
		t.Fatal("genesis retry changed its first authorization context or ciphertext", err)
	}
	if _, err := stager.stageHumanGenesis(ctx, strings.Repeat("b", 32), boot, fact, recoveryJournalReplayCursor{Sequence: expected.Sequence + 1, Hash: strings.Repeat("f", 64)}); !errors.Is(err, errRecoveryJournalConflict) {
		t.Fatal("a genesis intent was reauthorized at another predecessor", err)
	}
	delivery, err := store.send(ctx, first.EventID)
	if err != nil || !delivery.Saved || delivery.Record.Sequence != expected.Sequence+1 {
		t.Fatal("private genesis did not recover its accepted receipt", err)
	}
	tx, err = store.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var unchanged bool
	if err := tx.QueryRow(ctx, `SELECT blocked AND sequence=0 AND identity_verified_at IS NULL AND head IS NULL
 AND (SELECT count(*) FROM public.users)=$1 AND (SELECT count(*) FROM public.memberships)=$2
 AND NOT EXISTS(SELECT 1 FROM public.recovery_journal_intents WHERE event_id=$3)
 FROM public.recovery_journal_checkpoint WHERE singleton`, len(graph.Principals), len(graph.Memberships), strings.Repeat("6", 32)).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("publishing a genesis applied grants or opened the current-identity gate", err)
	}
}
