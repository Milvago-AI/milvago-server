package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

type recoveryHumanChunkFactEncoder interface {
	recoveryFact(string) (recoveryJournalFact, error)
}

func recoveryHumanChunkEncoder(t *testing.T, chunk recoveryHumanGraphChunk) recoveryHumanChunkFactEncoder {
	t.Helper()
	encoder, ok := any(chunk).(recoveryHumanChunkFactEncoder)
	if !ok {
		t.Fatal("typed human graph fragment encoder is unavailable")
	}
	return encoder
}

func recoveryHumanChunkTestFact(t *testing.T, root string, chunk recoveryHumanGraphChunk) recoveryJournalFact {
	t.Helper()
	fact, err := recoveryHumanChunkEncoder(t, chunk).recoveryFact(root)
	if err != nil {
		t.Fatal("a bounded graph fragment did not become a typed fact", err)
	}
	return fact
}

func TestRecoveryHumanJournalChunksEncryptEightThousandPrincipalsWithoutChangingLegacyFactWire(t *testing.T) {
	graph := recoveryHumanGraphFixture(8000)
	master := bytes.Repeat([]byte{23}, 32)
	event := recoveryJournalTestEvent()
	event.Kind = "human_graph_chunk"
	if _, err := sealRecoveryJournalEvent(master, event, []byte(`{}`)); err != nil {
		t.Fatal("human graph fragments are unavailable in the authenticated journal protocol", err)
	}
	chunks, err := chunkRecoveryHumanGraph(graph)
	if err != nil || len(chunks) < 2 {
		t.Fatal("graph fixture did not span chunks", err)
	}
	var restored []recoveryHumanGraphChunk
	for index, chunk := range chunks {
		fact := recoveryHumanChunkTestFact(t, graph.Root, chunk)
		plain, err := json.Marshal(fact)
		if err != nil || len(plain) > recoveryJournalPayloadLimit {
			t.Fatal("typed fragment exceeded the encrypted payload cap", err)
		}
		event.EventID = fmt.Sprintf("%032x", index+100)
		sealed, err := sealRecoveryJournalFact(master, event, fact)
		if err != nil {
			t.Fatal(err)
		}
		opened, err := openRecoveryJournalFact(master, sealed)
		if err != nil || opened != fact {
			t.Fatal("fragment facts did not retain their exact encrypted identity", err)
		}
		var fields struct {
			GraphPart string `json:"graph_part"`
		}
		wire, _ := json.Marshal(opened)
		if err := json.Unmarshal(wire, &fields); err != nil || fields.GraphPart == "" {
			t.Fatal("fragment body was erased", err)
		}
		var recovered recoveryHumanGraphChunk
		if err := decodeRecoveryJournalJSON([]byte(fields.GraphPart), &recovered); err != nil {
			t.Fatal(err)
		}
		restored = append(restored, recovered)
	}
	joined, err := joinRecoveryHumanGraph(restored)
	if err != nil {
		t.Fatal(err)
	}
	wanted, _ := encodeRecoveryHumanGraph(graph)
	actual, err := encodeRecoveryHumanGraph(joined)
	if err != nil || !bytes.Equal(wanted, actual) {
		t.Fatal("encrypted fragments lost principals or membership generations", err)
	}
	legacy := recoveryJournalFact{Version: 1, Organization: graph.Root, TargetType: "account", Target: "33333333-3333-4333-8333-333333333333"}
	wire, err := json.Marshal(legacy)
	if err != nil || string(wire) != `{"v":1,"organization":"11111111-1111-4111-8111-111111111111","target_type":"account","target":"33333333-3333-4333-8333-333333333333"}` {
		t.Fatal("adding fragment facts rewrote legacy fact bytes", err)
	}
	contaminatedLegacy := legacy
	contaminatedLegacy.GraphPart = recoveryHumanChunkTestFact(t, graph.Root, chunks[0]).GraphPart
	legacyEvent := recoveryJournalTestEvent()
	legacyEvent.Kind = "revoke_identity"
	if _, err := sealRecoveryJournalFact(master, legacyEvent, contaminatedLegacy); err == nil {
		t.Fatal("an otherwise valid legacy fact accepted an unrelated graph fragment")
	}

}

func TestRecoveryHumanJournalChunksRejectMalformedMetadataAndCrossKindFields(t *testing.T) {
	graph := recoveryHumanGraphFixture(100)
	chunks, err := chunkRecoveryHumanGraph(graph)
	if err != nil || len(chunks) < 2 {
		t.Fatal(err)
	}
	for _, name := range []string{"version", "profile", "hash", "index", "total", "empty", "oversized", "short_nonfinal"} {
		t.Run(name, func(t *testing.T) {
			chunk := chunks[0]
			switch name {
			case "version":
				chunk.Version = 2
			case "profile":
				chunk.Profile = "image/png"
			case "hash":
				chunk.Hash = strings.Repeat("A", 64)
			case "index":
				chunk.Index = -1
			case "total":
				chunk.Total = recoveryHumanGraphWireLimit/recoveryHumanGraphChunkBytes + 1
			case "empty":
				chunk.Data = nil
			case "oversized":
				chunk.Data = make([]byte, recoveryHumanGraphChunkBytes+1)
			case "short_nonfinal":
				chunk.Data = chunk.Data[:1]
			}
			if _, err := recoveryHumanChunkEncoder(t, chunk).recoveryFact(graph.Root); err == nil {
				t.Fatal("malformed fragment metadata became a journal fact")
			}
		})
	}
	fact := recoveryHumanChunkTestFact(t, graph.Root, chunks[0])
	master := bytes.Repeat([]byte{23}, 32)
	event := recoveryJournalTestEvent()
	event.Kind = "human_graph_chunk"
	for _, name := range []string{"organization", "profile", "target", "floor", "cutover", "target_type"} {
		t.Run(name, func(t *testing.T) {
			bad := fact
			switch name {
			case "organization":
				bad.Organization = "image/png"
			case "profile":
				bad.Profile = "33333333-3333-4333-8333-333333333333"
			case "target":
				bad.Target = graph.Root
			case "floor":
				bad.FloorMicros = 1
			case "cutover":
				bad.Cutover = graph.Root
			case "target_type":
				bad.TargetType = "account"
			}
			if _, err := sealRecoveryJournalFact(master, event, bad); err == nil {
				t.Fatal("unrelated or substituted fragment fields were accepted")
			}
		})
	}
	part, _ := json.Marshal(chunks[0])
	for name, body := range map[string]string{
		"image": "image/png", "json_type": `["image"]`, "oversized_body": strings.Repeat("x", recoveryJournalPayloadLimit+1),
		"whitespace": " " + string(part), "unknown_field": string(part[:len(part)-1]) + `,"extra":true}`,
		"duplicate_field":      string(part[:len(part)-1]) + `,"v":1}`,
		"profile_substitution": strings.Replace(string(part), graph.Profile, "33333333-3333-4333-8333-333333333333", 1),
	} {
		t.Run("body_"+name, func(t *testing.T) {
			wire, _ := json.Marshal(fact)
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(wire, &fields); err != nil {
				t.Fatal(err)
			}
			fields["graph_part"], _ = json.Marshal(body)
			wire, _ = json.Marshal(fields)
			var bad recoveryJournalFact
			if err := json.Unmarshal(wire, &bad); err != nil {
				t.Fatal(err)
			}
			if _, err := sealRecoveryJournalFact(master, event, bad); err == nil {
				t.Fatal("ambiguous fragment body was accepted")
			}
		})
	}
	conditional := event
	conditional.ExpectedHash = recoveryJournalRootHash
	if _, err := sealRecoveryJournalFact(master, conditional, fact); err == nil {
		t.Fatal("a data fragment acquired a conditional grant predecessor")
	}
	for _, kind := range []string{"erase_subject", "retention_floor", "revoke_identity", "admission_floor", "receipt_cutover", "membership_profile"} {
		event.Kind = kind
		if kind == "membership_profile" {
			event.ExpectedHash = recoveryJournalRootHash
		}
		if _, err := sealRecoveryJournalFact(master, event, fact); err == nil {
			t.Fatal("a data fragment masqueraded as another recovery operation", kind)
		}
	}
}

func TestRecoveryHumanJournalChunksRequireProfileAndPrivateStagingWithoutOpeningGate(t *testing.T) {
	t.Run("storage_and_tls", func(t *testing.T) {
		f := newRecoveryJournalStorageFixture(t)
		ctx := context.Background()
		graph := recoveryHumanGraphFixture(1)
		chunks, err := chunkRecoveryHumanGraph(graph)
		if err != nil {
			t.Fatal(err)
		}
		fact := recoveryHumanChunkTestFact(t, graph.Root, chunks[0])
		event, err := sealRecoveryJournalFact(f.master, recoveryJournalEnvelope{Version: 1, Instance: f.store.instance, EventID: strings.Repeat("8", 32), KeyID: strings.Repeat("3", 32), Kind: "human_graph_chunk"}, fact)
		if err != nil {
			t.Fatal(err)
		}
		if record, err := f.store.append(ctx, event); err == nil || record.Sequence != 0 {
			t.Fatal("a fragment was accepted before a generation profile existed", err)
		}
		err = recoveryJournalMembershipRawInsert(t, f, recoveryJournalRecord{Envelope: event, SigningKey: f.store.signingKey, Sequence: 1, Previous: recoveryJournalRootHash})
		var postgres *pgconn.PgError
		if !errors.As(err, &postgres) || postgres.Code != "23514" {
			t.Fatal("direct journal INSERT bypassed the required profile", err)
		}
		if _, err := f.store.append(ctx, recoveryJournalMembershipProfileEvent(t, f, strings.Repeat("2", 32), 0, recoveryJournalRootHash)); err != nil {
			t.Fatal(err)
		}
		headBefore, err := f.store.head(ctx, strings.Repeat("a", 64))
		if err != nil {
			t.Fatal(err)
		}
		conditional := event
		conditional.ExpectedSequence, conditional.ExpectedHash = headBefore.Sequence, headBefore.Hash
		err = recoveryJournalMembershipRawInsert(t, f, recoveryJournalRecord{Envelope: conditional, SigningKey: f.store.signingKey, Sequence: 2, Previous: headBefore.Hash})
		if !errors.As(err, &postgres) || postgres.Code != "23514" {
			t.Fatal("direct INSERT admitted a conditional data fragment", err)
		}
		tlsFixture := newRecoveryJournalTLSFixture(t)
		service := startRecoveryJournalHTTPFixture(t, f.store, tlsFixture)
		client, err := newRecoveryJournalClient(service.URL, f.store.instance, f.store.signingKey, f.store.publicKeys, tlsFixture.client, tlsFixture.roots)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.http.CloseIdleConnections)
		first, err := client.append(ctx, event)
		if err != nil || first.Sequence != 2 {
			t.Fatal("a bounded encrypted fragment was not durably accepted", err)
		}
		if _, err := f.store.append(ctx, f.event(t, strings.Repeat("9", 32))); err != nil {
			t.Fatal(err)
		}
		retried, err := client.append(ctx, event)
		if err != nil || retried.Sequence != first.Sequence || !bytes.Equal(retried.Signature, first.Signature) {
			t.Fatal("fragment retry changed its original signed receipt", err)
		}
		head, err := client.head(ctx, 0, recoveryJournalRootHash)
		if err != nil || head.Sequence != 3 || head.ProfileSequence != 1 {
			t.Fatal("fragment transport rebound the unique profile", err)
		}
	})
	t.Run("private_staging_and_runtime_refusal", func(t *testing.T) {
		p, store, _ := newRecoveryMembershipBootstrapFixture(t)
		_, _, creator, _ := recoveryJournalProducerOnFixture(t, p, store, recoveryMembershipProfileFact(t, p))
		ctx := context.Background()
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
		chunks, err := chunkRecoveryHumanGraph(graph)
		if err != nil {
			t.Fatal(err)
		}
		fact := recoveryHumanChunkTestFact(t, graph.Root, chunks[0])
		runtimeTx := recoveryJournalProducerTx(t, p)
		_, err = creator.stage(ctx, runtimeTx, p.org, strings.Repeat("6", 32), "human_graph_chunk", fact)
		var postgres *pgconn.PgError
		if !errors.Is(err, errRecoveryJournalEvidence) {
			t.Fatal("runtime producer did not return its sanitized refusal", err)
		}
		rollbackReadmodelWork(runtimeTx)
		// A sanitized caller error must not hide a missing database refusal.
		rawTx := recoveryJournalProducerTx(t, p)
		if _, err := rawTx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, store.instance); err != nil {
			t.Fatal(err)
		}
		candidate, err := sealRecoveryJournalFact(creator.keys[creator.keyID], recoveryJournalEnvelope{Version: 1, Instance: creator.instance, EventID: strings.Repeat("6", 32), KeyID: creator.keyID, Kind: "human_graph_chunk"}, fact)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := json.Marshal(candidate)
		if err != nil {
			t.Fatal(err)
		}
		var saved []byte
		err = rawTx.QueryRow(ctx, `SELECT public.prepare_recovery_journal_intent($1,$2,$3,$4)`, p.org, store.instance, candidate.EventID, wire).Scan(&saved)
		if !errors.As(err, &postgres) || postgres.Code != "22023" {
			t.Fatal("direct runtime SQL could stage a human graph fragment", err)
		}
		rollbackReadmodelWork(rawTx)
		first, err := store.stage(ctx, strings.Repeat("8", 32), "human_graph_chunk", fact)
		if err != nil {
			t.Fatal(err)
		}
		store.keyID = strings.Repeat("9", 32)
		store.decryptionKeys[store.keyID] = bytes.Repeat([]byte{45}, 32)
		retried, err := store.stage(ctx, strings.Repeat("8", 32), "human_graph_chunk", fact)
		if err != nil || first.KeyID != retried.KeyID || !bytes.Equal(first.Ciphertext, retried.Ciphertext) {
			t.Fatal("key rotation replaced the first fragment intent", err)
		}
		delivery, err := store.send(ctx, first.EventID)
		if err != nil || !delivery.Saved || delivery.Record.Sequence != 2 {
			t.Fatal("private fragment intent did not recover its durable receipt", err)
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
			t.Fatal("a fragment changed human authority, replay state or the traffic gate", err)
		}
	})
}
