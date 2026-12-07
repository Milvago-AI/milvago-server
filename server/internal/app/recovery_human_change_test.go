package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

type humanChangeFactFactory interface {
	recoveryFact() (recoveryJournalFact, error)
}

func humanChangeDelta(t *testing.T, g recoveryHumanGraph) recoveryHumanDelta {
	t.Helper()
	p := g.Principals[0]
	p.DisplayName = "Changed synthetic principal"
	value := humanDeltaValue(t, g, 0, []humanDeltaTestChange{{Kind: "principal", Key: p.ID, Principal: &p}})
	wire := humanDeltaEncode(t, value)
	defer clear(wire)
	delta, err := decodeRecoveryHumanDelta(wire)
	if err != nil {
		t.Fatal(err)
	}
	return delta
}

func humanChangeFact(t *testing.T, delta recoveryHumanDelta) recoveryJournalFact {
	t.Helper()
	factory, ok := any(delta).(humanChangeFactFactory)
	if !ok {
		t.Fatal("encrypted human change fact factory is unavailable")
	}
	fact, err := factory.recoveryFact()
	if err != nil {
		t.Fatal(err)
	}
	return fact
}

func humanChangeBody(t *testing.T, fact recoveryJournalFact) string {
	t.Helper()
	wire, err := json.Marshal(fact)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	var fields struct {
		Body string `json:"human_change"`
	}
	if err = json.Unmarshal(wire, &fields); err != nil || fields.Body == "" {
		t.Fatal("human change body was lost", err)
	}
	return fields.Body
}

func humanChangeEnvelope(t *testing.T, master []byte, instance, id string, fact recoveryJournalFact, sequence uint64, hash string) recoveryJournalEnvelope {
	t.Helper()
	event, err := sealRecoveryJournalFact(master, recoveryJournalEnvelope{Version: 1, Instance: instance, EventID: id, KeyID: strings.Repeat("3", 32), Kind: "human_change", ExpectedSequence: sequence, ExpectedHash: hash}, fact)
	if err != nil {
		t.Fatal("human changes are unavailable in the authenticated journal protocol", err)
	}
	return event
}

func TestRecoveryHumanChangeEncryptedDeltaRetainsEightThousandPrincipalStateAndLegacyWire(t *testing.T) {
	g := recoveryHumanGraphFixture(8000)
	delta := humanChangeDelta(t, g)
	fact := humanChangeFact(t, delta)
	master := bytes.Repeat([]byte{23}, 32)
	event := humanChangeEnvelope(t, master, strings.Repeat("1", 32), strings.Repeat("a", 32), fact, 4, strings.Repeat("c", 64))
	opened, err := openRecoveryJournalFact(master, event)
	if err != nil || opened != fact {
		t.Fatal("human delta did not retain its exact encrypted identity", err)
	}
	after, err := g.applyHumanDelta([]byte(humanChangeBody(t, opened)), 0)
	if err != nil || len(after.Principals) != 8000 || after.Principals[0].DisplayName != "Changed synthetic principal" || g.Principals[0].DisplayName == after.Principals[0].DisplayName {
		t.Fatal("small encrypted delta lost or mutated the complete authority state", err)
	}
	wire, _ := json.Marshal(event)
	if bytes.Contains(wire, []byte("Changed synthetic principal")) || bytes.Contains(wire, []byte(g.Root)) || bytes.Contains(wire, []byte(g.Profile)) {
		t.Fatal("opaque journal envelope exposed human data")
	}
	legacy := recoveryJournalFact{Version: 1, Organization: g.Root, TargetType: "device", Target: "33333333-3333-4333-8333-333333333333"}
	wire, _ = json.Marshal(legacy)
	if string(wire) != `{"v":1,"organization":"11111111-1111-4111-8111-111111111111","target_type":"device","target":"33333333-3333-4333-8333-333333333333"}` {
		t.Fatal("human delta field changed legacy fact bytes")
	}
	for _, name := range []string{"unconditional", "root", "changed-sequence", "changed-hash", "changed-kind", "changed-key"} {
		t.Run(name, func(t *testing.T) {
			altered := event
			switch name {
			case "unconditional":
				altered.ExpectedSequence = 0
				altered.ExpectedHash = ""
			case "root":
				altered.ExpectedSequence = 0
				altered.ExpectedHash = recoveryJournalRootHash
			case "changed-sequence":
				altered.ExpectedSequence++
			case "changed-hash":
				altered.ExpectedHash = strings.Repeat("d", 64)
			case "changed-kind":
				altered.Kind = "revoke_identity"
			case "changed-key":
				altered.KeyID = strings.Repeat("8", 32)
			}
			if _, err := openRecoveryJournalFact(master, altered); err == nil {
				t.Fatal("human change accepted a substituted authenticated context")
			}
			if name == "unconditional" || name == "root" {
				if _, err := sealRecoveryJournalFact(master, altered, fact); err == nil {
					t.Fatal("human change did not require a positive exact predecessor")
				}
			}
		})
	}
}

func TestRecoveryHumanChangeRejectsCrossKindFieldsAndNoncanonicalPayload(t *testing.T) {
	g := recoveryHumanGraphFixture(3)
	fact := humanChangeFact(t, humanChangeDelta(t, g))
	body := humanChangeBody(t, fact)
	for _, tc := range []struct {
		name, field string
		value       any
	}{
		{"target", "target", g.Principals[1].ID}, {"floor", "floor_us", 1}, {"cutover", "cutover", g.Principals[1].ID},
		{"chunk", "graph_part", "{}"}, {"genesis", "graph_commit", "{}"}, {"generation", "membership_generation", g.Memberships[1].Generation},
		{"profile", "profile", "99999999-9999-4999-8999-999999999999"}, {"organization", "organization", "99999999-9999-4999-8999-999999999999"},
		{"space", "human_change", body + " "}, {"trailing", "human_change", body + "{}"}, {"case-alias", "human_change", strings.Replace(body, `"revision"`, `"Revision"`, 1)},
		{"unknown-field", "human_change", strings.Replace(body, `"v":1`, `"v":1,"unexpected":true`, 1)},
		{"image-in-actor", "human_change", strings.Replace(body, `"actor":"`+g.Principals[0].ID+`"`, `"actor":{"image":"data:image/png;base64,AA=="}`, 1)},
		{"string-revision", "human_change", strings.Replace(body, `"revision":0`, `"revision":"0"`, 1)},
		{"oversize", "human_change", strings.Repeat("x", 32769)}, {"empty", "human_change", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			malformed := recoveryHumanGenesisReplaceField(t, fact, tc.field, tc.value)
			if malformed.valid("human_change") {
				t.Fatal("invalid human change data was accepted")
			}
		})
	}
	legacy := recoveryJournalFact{Version: 1, Organization: g.Root, TargetType: "device", Target: g.Principals[1].ID}
	legacy = recoveryHumanGenesisReplaceField(t, legacy, "human_change", body)
	if legacy.valid("revoke_identity") {
		t.Fatal("legacy revocation accepted an unrelated human delta")
	}
	master := bytes.Repeat([]byte{23}, 32)
	event := humanChangeEnvelope(t, master, strings.Repeat("1", 32), strings.Repeat("a", 32), fact, 1, strings.Repeat("b", 64))
	raw, _ := json.Marshal(fact)
	raw = bytes.Replace(raw, []byte(`"human_change":`), []byte(`"Human_Change":`), 1)
	authenticated, err := sealRecoveryJournalEvent(master, event, raw)
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = openRecoveryJournalFact(master, authenticated); err == nil {
		t.Fatal("authenticated payload accepted a noncanonical outer field name")
	}
}

func TestRecoveryHumanChangeBoundsTheEscapedOuterFactBeforeEncryption(t *testing.T) {
	g := recoveryHumanGraphFixture(3)
	delta := humanChangeDelta(t, g)
	factory, ok := any(delta).(humanChangeFactFactory)
	if !ok {
		t.Fatal("encrypted human change fact factory is unavailable")
	}
	if _, err := factory.recoveryFact(); err != nil {
		t.Fatal(err)
	}
	value := humanDeltaValue(t, g, 0, nil)
	for _, p := range g.Principals[1:] {
		p.DisplayName = strings.Repeat(`"`, 4096)
		value.Changes = append(value.Changes, humanDeltaTestChange{Kind: "principal", Key: p.ID, Principal: &p})
	}
	raw := humanDeltaEncode(t, value)
	if len(raw) >= recoveryJournalPayloadLimit {
		t.Fatal("fixture did not isolate the escaped outer fact limit", len(raw))
	}
	large, err := decodeRecoveryHumanDelta(raw)
	if err != nil {
		t.Fatal(err)
	}
	outer, _ := json.Marshal(map[string]any{"v": 1, "organization": g.Root, "target_type": "human_authority", "profile": g.Profile, "human_change": string(raw)})
	if len(outer) <= recoveryJournalPayloadLimit {
		t.Fatal("fixture did not exceed the encrypted outer payload", len(outer))
	}
	clear(outer)
	clear(raw)
	factory = any(large).(humanChangeFactFactory)
	if result, err := factory.recoveryFact(); err == nil || result != (recoveryJournalFact{}) {
		t.Fatal("oversized escaped outer fact returned an encryptable partial result")
	}
}

func TestRecoveryHumanChangeJournalRequiresGenesisAndKeepsConditionalReceiptAcrossInterleaving(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	ctx := context.Background()
	g := recoveryHumanGraphFixture(3)
	fact := humanChangeFact(t, humanChangeDelta(t, g))
	if _, err := f.store.append(ctx, f.event(t, strings.Repeat("a", 32))); err != nil {
		t.Fatal(err)
	}
	head, err := f.store.head(ctx, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	event := humanChangeEnvelope(t, f.master, f.store.instance, strings.Repeat("8", 32), fact, head.Sequence, head.Hash)
	if record, err := f.store.append(ctx, event); err == nil || record.Sequence != 0 {
		t.Fatal("human change was accepted without profile and genesis", err)
	}
	if _, err = f.store.append(ctx, recoveryJournalMembershipProfileEvent(t, f, strings.Repeat("b", 32), head.Sequence, head.Hash)); err != nil {
		t.Fatal(err)
	}
	head, err = f.store.head(ctx, strings.Repeat("b", 64))
	if err != nil {
		t.Fatal(err)
	}
	event = humanChangeEnvelope(t, f.master, f.store.instance, strings.Repeat("8", 32), fact, head.Sequence, head.Hash)
	if record, err := f.store.append(ctx, event); err == nil || record.Sequence != 0 {
		t.Fatal("profile alone enabled human changes", err)
	}
	chunks, err := chunkRecoveryHumanGraph(g)
	if err != nil {
		t.Fatal(err)
	}
	for i, chunk := range chunks {
		id := strings.Repeat("c", 31) + string("0123456789abcdef"[i])
		part, err := sealRecoveryJournalFact(f.master, recoveryJournalEnvelope{Version: 1, Instance: f.store.instance, EventID: id, KeyID: strings.Repeat("3", 32), Kind: "human_graph_chunk"}, recoveryHumanChunkTestFact(t, g.Root, chunk))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.store.append(ctx, part); err != nil {
			t.Fatal(err)
		}
	}
	head, err = f.store.head(ctx, strings.Repeat("c", 64))
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := sealRecoveryJournalFact(f.master, recoveryJournalEnvelope{Version: 1, Instance: f.store.instance, EventID: strings.Repeat("d", 32), KeyID: strings.Repeat("3", 32), Kind: "human_genesis", ExpectedSequence: head.Sequence, ExpectedHash: head.Hash}, recoveryHumanGenesisFactForTest(t, g))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.append(ctx, genesis); err != nil {
		t.Fatal(err)
	}
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, f.store, tlsFixture)
	client, err := newRecoveryJournalClient(service.URL, f.store.instance, f.store.signingKey, f.store.publicKeys, tlsFixture.client, tlsFixture.roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.http.CloseIdleConnections)
	head, err = client.head(ctx, 0, recoveryJournalRootHash)
	if err != nil {
		t.Fatal(err)
	}
	event = humanChangeEnvelope(t, f.master, f.store.instance, strings.Repeat("8", 32), fact, head.Sequence, head.Hash)
	first, err := client.append(ctx, event)
	if err != nil {
		t.Fatal("complete human change did not receive a signed receipt", err)
	}
	if _, err = f.store.append(ctx, f.event(t, strings.Repeat("e", 32))); err != nil {
		t.Fatal(err)
	}
	repeated, err := client.append(ctx, event)
	if err != nil || repeated.Sequence != first.Sequence || !bytes.Equal(repeated.Signature, first.Signature) {
		t.Fatal("later records replaced the original human receipt", err)
	}
	stale := humanChangeEnvelope(t, f.master, f.store.instance, strings.Repeat("9", 32), fact, head.Sequence, head.Hash)
	record, rejection, err := client.resolveConditional(ctx, stale)
	if err != nil || record.Sequence != 0 || len(rejection) == 0 {
		t.Fatal("stale human proposal was not independently rejected", err)
	}
}

func TestRecoveryHumanChangeProducerKeepsFirstIntentAndDoesNotApplyAcceptedRights(t *testing.T) {
	f := newHumanPendingFixture(t)
	ctx := context.Background()
	g, err := f.store.snapshotHumanGraph(ctx, f.boot)
	if err != nil {
		t.Fatal(err)
	}
	delta := humanChangeDelta(t, g)
	fact := humanChangeFact(t, delta)
	id := strings.Repeat("8", 32)
	tx := recoveryJournalProducerTx(t, f.p)
	if _, err = f.creator.stage(ctx, tx, f.p.org, id, "human_change", fact); err == nil {
		t.Fatal("runtime staged an unconditional human change")
	}
	rollbackReadmodelWork(tx)
	foreign := delta
	foreign.Profile = "99999999-9999-4999-8999-999999999999"
	tx = recoveryJournalProducerTx(t, f.p)
	if _, err = f.creator.stageAtHead(ctx, tx, f.p.org, id, "human_change", humanChangeFact(t, foreign), f.cursor); err == nil {
		t.Fatal("runtime staged another profile's human change")
	}
	rollbackReadmodelWork(tx)
	tx = recoveryJournalProducerTx(t, f.p)
	first, err := f.creator.stageAtHead(ctx, tx, f.p.org, id, "human_change", fact, f.cursor)
	if err != nil {
		t.Fatal("runtime could not stage its bounded conditional human change", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	delivery, err := f.store.send(ctx, id)
	if err != nil || !delivery.Saved || delivery.Record.Sequence != f.cursor.Sequence+1 {
		t.Fatal("human change did not retain its signed acceptance", err)
	}
	f.creator.keyID = strings.Repeat("a", 32)
	f.creator.keys[f.creator.keyID] = bytes.Repeat([]byte{44}, 32)
	tx = recoveryJournalProducerTx(t, f.p)
	repeated, err := f.creator.stageAtHead(ctx, tx, f.p.org, id, "human_change", fact, f.cursor)
	if err != nil || !bytes.Equal(repeated.Ciphertext, first.Ciphertext) || repeated.KeyID != first.KeyID {
		t.Fatal("human retry replaced its first intent or encryption key", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	changed := delta
	changed.Revision++
	tx = recoveryJournalProducerTx(t, f.p)
	if _, err = f.creator.stageAtHead(ctx, tx, f.p.org, id, "human_change", humanChangeFact(t, changed), f.cursor); !errors.Is(err, errRecoveryJournalConflict) {
		t.Fatal("runtime rebased the original human decision", err)
	}
	rollbackReadmodelWork(tx)
	current, err := f.store.snapshotHumanGraph(ctx, f.boot)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := encodeRecoveryHumanGraph(g)
	after, _ := encodeRecoveryHumanGraph(current)
	if !bytes.Equal(before, after) {
		t.Fatal("journal acceptance applied human rights without its dedicated applier")
	}
	clear(before)
	clear(after)
	read, err := f.store.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(read)
	var sequence uint64
	if err = read.QueryRow(ctx, `SELECT sequence FROM public.recovery_journal_checkpoint WHERE singleton`).Scan(&sequence); err != nil || sequence != f.cursor.Sequence {
		t.Fatal("acceptance changed the boot recovery checkpoint", err)
	}
}

func TestRecoveryHumanChangeRawJournalInsertCannotBypassPrerequisites(t *testing.T) {
	for _, name := range []string{"unconditional", "initial-expectation", "missing-genesis"} {
		t.Run(name, func(t *testing.T) {
			f := newRecoveryJournalStorageFixture(t)
			event := recoveryJournalTestEvent()
			event.Kind = "human_change"
			event.Ciphertext = bytes.Repeat([]byte{1}, 29)
			sequence := uint64(1)
			previous := recoveryJournalRootHash
			switch name {
			case "initial-expectation":
				event.ExpectedHash = recoveryJournalRootHash
			case "missing-genesis":
				if _, err := f.store.append(context.Background(), f.event(t, strings.Repeat("a", 32))); err != nil {
					t.Fatal(err)
				}
				head, err := f.store.head(context.Background(), strings.Repeat("a", 64))
				if err != nil {
					t.Fatal(err)
				}
				if _, err = f.store.append(context.Background(), recoveryJournalMembershipProfileEvent(t, f, strings.Repeat("b", 32), head.Sequence, head.Hash)); err != nil {
					t.Fatal(err)
				}
				head, err = f.store.head(context.Background(), strings.Repeat("b", 64))
				if err != nil {
					t.Fatal(err)
				}
				sequence = head.Sequence + 1
				previous = head.Hash
				event.ExpectedSequence = head.Sequence
				event.ExpectedHash = head.Hash
			}
			err := recoveryJournalMembershipRawInsert(t, f, recoveryJournalRecord{Envelope: event, SigningKey: f.store.signingKey, Sequence: sequence, Previous: previous})
			var pgerr *pgconn.PgError
			if !errors.As(err, &pgerr) || pgerr.Code != "23514" {
				t.Errorf("restricted journal SQL bypassed human change prerequisites: %v", err)
			}
		})
	}
}

const humanChangePreviousJournalAppend = `
DECLARE last_sequence bigint; last_hash bytea; previous text; envelope jsonb; expected_sequence text;
BEGIN
 IF TG_OP<>'INSERT' OR NEW.instance IS DISTINCT FROM nullif(current_setting('milvago.recovery_instance',true),'') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='recovery journal instance scope is unavailable';
 END IF;
 -- CHECK constraints run after BEFORE triggers. Bound the opaque input before
 -- taking the chain lock or invoking either the UTF8 or JSON decoder.
 IF NEW.sequence IS NULL OR NEW.sequence<1 OR NEW.record IS NULL
 OR octet_length(NEW.record) NOT BETWEEN 2 AND 65536
 OR NEW.record_hash IS NULL OR octet_length(NEW.record_hash)<>32 THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal record is outside its structural bounds';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('milvago/recovery/journal/'||NEW.instance,0));
 SELECT r.sequence,r.record_hash INTO last_sequence,last_hash FROM public.recovery_journal_records r
 WHERE r.instance=NEW.instance ORDER BY r.sequence DESC LIMIT 1;
 previous:=(convert_from(NEW.record,'UTF8')::jsonb)->>'previous';
 IF NEW.sequence<>coalesce(last_sequence,0)+1 OR previous IS DISTINCT FROM coalesce(encode(last_hash,'hex'),repeat('0',64)) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal append is not contiguous';
 END IF;
 envelope:=(convert_from(NEW.record,'UTF8')::jsonb)->'envelope';
 IF envelope->>'kind'='human_graph_chunk' AND (envelope ? 'expected_hash' OR envelope ? 'expected_sequence'
 OR NOT EXISTS(SELECT 1 FROM public.recovery_journal_membership_profile WHERE instance=NEW.instance)) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='human graph fragments require a bound profile and no conditional predecessor';
 END IF;
 IF envelope->>'kind'='human_genesis' AND (NOT(envelope ? 'expected_hash')
 OR NOT EXISTS(SELECT 1 FROM public.recovery_journal_membership_profile WHERE instance=NEW.instance AND sequence<NEW.sequence)) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='human genesis requires its accepted profile and exact predecessor';
 END IF;
 IF envelope->>'kind'='membership_profile' AND NOT(envelope ? 'expected_hash') THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='membership profile requires its expected predecessor';
 END IF;
 IF envelope ? 'expected_hash' THEN
  IF jsonb_typeof(envelope->'expected_hash') IS DISTINCT FROM 'string'
   OR envelope->>'expected_hash' IS DISTINCT FROM previous THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal expected predecessor does not match';
  END IF;
  IF NEW.sequence=1 THEN
   IF envelope ? 'expected_sequence' THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal initial expectation is not canonical';
   END IF;
  ELSE
   expected_sequence:=envelope->>'expected_sequence';
   IF jsonb_typeof(envelope->'expected_sequence') IS DISTINCT FROM 'number'
    OR expected_sequence !~ '^[1-9][0-9]{0,18}$' THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal expected sequence is invalid';
   END IF;
   IF expected_sequence::numeric<>NEW.sequence-1 THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal expected sequence does not match';
   END IF;
  END IF;
 ELSIF envelope ? 'expected_sequence' THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal expected hash is missing';
 END IF;
 RETURN NEW;
END `
const humanChangePreviousProducerSQL = `CREATE OR REPLACE FUNCTION public.require_recovery_intent_producer_context(tenant uuid,wanted_instance text)
RETURNS void LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_generic_plan SET jit=off AS $context$
BEGIN
 IF wanted_instance!~'^[0-9a-f]{32}$'
 OR tenant::text IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')
 OR wanted_instance IS DISTINCT FROM nullif(current_setting('milvago.recovery_instance',true),'')
 OR NOT EXISTS(SELECT 1 FROM public.organizations WHERE id=tenant)
 OR NOT EXISTS(SELECT 1 FROM public.recovery_journal_checkpoint WHERE singleton AND instance=wanted_instance) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='recovery intent producer context is unavailable';
 END IF;
END $context$;
REVOKE ALL ON FUNCTION public.require_recovery_intent_producer_context(uuid,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.prepare_recovery_journal_intent(tenant uuid,wanted_instance text,wanted_event text,wanted_envelope bytea)
RETURNS bytea LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_generic_plan SET jit=off AS $prepare$
DECLARE j jsonb; ciphertext bytea; canonical bytea; existing bytea; existing_org uuid;
 expected_metadata text:=''; expected_fields integer:=0; expected_sequence text;
BEGIN
 PERFORM public.require_recovery_intent_producer_context(tenant,wanted_instance);
 IF wanted_event!~'^[0-9a-f]{32}$' OR octet_length(wanted_envelope) NOT BETWEEN 2 AND 65536 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery intent envelope';
 END IF;
 j:=convert_from(wanted_envelope,'UTF8')::jsonb;
 IF jsonb_typeof(j) IS DISTINCT FROM 'object' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery intent envelope';
 END IF;
 IF j ? 'expected_hash' THEN
  IF jsonb_typeof(j->'expected_hash') IS DISTINCT FROM 'string'
   OR ((j->>'expected_hash')~'^[0-9a-f]{64}$') IS NOT TRUE THEN
   RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery intent expected hash';
  END IF;
  IF j->>'expected_hash'=repeat('0',64) THEN
   IF j ? 'expected_sequence' THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='noncanonical recovery intent initial expectation';
   END IF;
   expected_fields:=1;
  ELSE
   expected_sequence:=j->>'expected_sequence';
   IF jsonb_typeof(j->'expected_sequence') IS DISTINCT FROM 'number'
    OR (expected_sequence~'^[1-9][0-9]{0,18}$') IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery intent expected sequence';
   END IF;
   IF expected_sequence::numeric>9223372036854775807 THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery intent expected sequence';
   END IF;
   expected_metadata:=format(',"expected_sequence":%s',expected_sequence);
   expected_fields:=2;
  END IF;
  expected_metadata:=expected_metadata||format(',"expected_hash":"%s"',j->>'expected_hash');
 ELSIF j ? 'expected_sequence' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='recovery intent expected hash is missing';
 END IF;
 IF (SELECT count(*) FROM jsonb_object_keys(j))<>6+expected_fields OR j->'v' IS DISTINCT FROM '1'::jsonb
 OR j->>'instance' IS DISTINCT FROM wanted_instance OR j->>'event' IS DISTINCT FROM wanted_event
 OR ((j->>'key')~'^[0-9a-f]{32}$') IS NOT TRUE
 OR ((j->>'kind') IN('erase_subject','retention_floor','revoke_identity','admission_floor','receipt_cutover','membership_profile')) IS NOT TRUE
 OR (j->>'kind'='membership_profile' AND expected_fields=0)
 OR jsonb_typeof(j->'ciphertext') IS DISTINCT FROM 'string'
 OR ((j->>'ciphertext')~'^[A-Za-z0-9+/]*={0,2}$') IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery intent envelope';
 END IF;
 ciphertext:=decode(j->>'ciphertext','base64');
 IF octet_length(ciphertext) NOT BETWEEN 29 AND 32796
 OR replace(encode(ciphertext,'base64'),E'\n','') IS DISTINCT FROM j->>'ciphertext' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery intent ciphertext';
 END IF;
 canonical:=convert_to(format('{"v":1,"instance":"%s","event":"%s","key":"%s","kind":"%s"%s,"ciphertext":"%s"}',
 wanted_instance,wanted_event,j->>'key',j->>'kind',expected_metadata,j->>'ciphertext'),'UTF8');
 IF canonical IS DISTINCT FROM wanted_envelope THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='noncanonical recovery intent envelope';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('milvago/recovery/intent/'||wanted_instance||'/'||wanted_event,0));
 SELECT i.organization_id,i.envelope INTO existing_org,existing FROM public.recovery_journal_intents i
 WHERE i.instance=wanted_instance AND i.event_id=wanted_event FOR UPDATE;
 IF FOUND THEN
  IF existing_org IS DISTINCT FROM tenant THEN
   RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='recovery intent scope is unavailable';
  END IF;
  RETURN existing;
 END IF;
 INSERT INTO public.recovery_journal_intents(instance,event_id,envelope,created_at,organization_id)
 VALUES(wanted_instance,wanted_event,canonical,clock_timestamp(),tenant);
 RETURN canonical;
END $prepare$;
REVOKE ALL ON FUNCTION public.prepare_recovery_journal_intent(uuid,text,text,bytea) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.recovery_journal_intent_status(tenant uuid,wanted_instance text,wanted_event text)
RETURNS TABLE(envelope bytea,record bytea) LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_generic_plan SET jit=off AS $status$
BEGIN
 PERFORM public.require_recovery_intent_producer_context(tenant,wanted_instance);
 IF wanted_event!~'^[0-9a-f]{32}$' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery intent identity';
 END IF;
 RETURN QUERY SELECT i.envelope,i.record FROM public.recovery_journal_intents i
 WHERE i.instance=wanted_instance AND i.event_id=wanted_event AND i.organization_id=tenant;
END $status$;
REVOKE ALL ON FUNCTION public.recovery_journal_intent_status(uuid,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.recovery_journal_retention_floor(tenant uuid,wanted_instance text,family text)
RETURNS bigint LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_generic_plan SET jit=off AS $floor$
DECLARE source_relation oid; source_function oid; floor_relation oid; source_column text; floor_at timestamptz;
BEGIN
 PERFORM public.require_recovery_intent_producer_context(tenant,wanted_instance);
 IF family='business' THEN
  source_relation:=to_regclass('public.settings'); source_function:=to_regprocedure('public.advance_conversation_read_floor()');
  floor_relation:=to_regclass('public.conversation_read_floors'); source_column:='retention_days';
 ELSIF family='identity' THEN
  source_relation:=to_regclass('public.privacy_settings'); source_function:=to_regprocedure('public.advance_identity_read_floor()');
  floor_relation:=to_regclass('public.identity_read_floors'); source_column:='configuration';
 ELSE
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery retention family';
 END IF;
 -- A parent update can advance several identity floors. Until every affected
 -- tenant is captured in one intent transaction, refuse a partial journal ACK.
 IF family='identity' AND EXISTS(SELECT 1 FROM public.organizations
 WHERE parent_id=tenant OR (id=tenant AND parent_id IS NOT NULL)) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='recovery retention hierarchy is unavailable';
 END IF;
 IF source_relation IS NULL OR source_function IS NULL OR floor_relation IS NULL
 OR NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.oid=floor_relation AND c.relkind='r' AND c.relpersistence='p'
 AND c.relowner=current_user::regrole AND c.relrowsecurity AND c.relforcerowsecurity)
 OR NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=source_function AND p.proowner=current_user::regrole AND p.prosecdef)
 OR NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=source_relation AND t.tgfoid=source_function
 AND NOT t.tgisinternal AND t.tgenabled='O' AND NOT t.tgdeferrable AND t.tgnargs=0 AND t.tgqual IS NULL
 AND t.tgtype=CASE family WHEN 'business' THEN 17 ELSE 25 END
 AND cardinality(t.tgattr)=1 AND t.tgattr[0]=(SELECT attnum FROM pg_attribute WHERE attrelid=source_relation AND attname=source_column)) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='recovery retention floor is unavailable';
 END IF;
 IF family='business' THEN
  SELECT retained_after INTO floor_at FROM public.conversation_read_floors WHERE organization_id=tenant;
 ELSE
  SELECT retained_after INTO floor_at FROM public.identity_read_floors WHERE organization_id=tenant;
 END IF;
 IF NOT FOUND OR floor_at IS NULL OR NOT isfinite(floor_at) OR floor_at<='1970-01-01 UTC'::timestamptz OR floor_at>clock_timestamp() THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='recovery retention floor is unavailable';
 END IF;
 RETURN (extract(epoch FROM floor_at)*1000000)::bigint;
END $floor$;
REVOKE ALL ON FUNCTION public.recovery_journal_retention_floor(uuid,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.recovery_journal_membership_epoch(tenant uuid,wanted_instance text)
RETURNS uuid LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_generic_plan SET jit=off AS $membership_epoch$
DECLARE local_epoch uuid; accepted_epoch uuid;
BEGIN
 PERFORM public.require_recovery_intent_producer_context(tenant,wanted_instance);
 SELECT epoch INTO local_epoch FROM ONLY public.membership_recovery_profile WHERE singleton;
 SELECT epoch INTO accepted_epoch FROM ONLY public.recovery_membership_binding WHERE instance=wanted_instance AND sequence>0 AND octet_length(record_hash)=32;
 IF local_epoch IS NULL OR accepted_epoch IS DISTINCT FROM local_epoch THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='recovery membership profile is not bound';
 END IF;
 RETURN local_epoch;
END $membership_epoch$;
REVOKE ALL ON FUNCTION public.recovery_journal_membership_epoch(uuid,text) FROM PUBLIC;
`

func TestRecoveryHumanChangeKnownSQLUpgradePreservesExistingIntentAndAppendContract(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	ctx := context.Background()
	event := f.event(t, strings.Repeat("a", 32))
	original, err := f.store.append(ctx, event)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.owner.Exec(ctx, `CREATE OR REPLACE FUNCTION public.require_recovery_journal_append() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $old$`+humanChangePreviousJournalAppend+`$old$`); err != nil {
		t.Fatal(err)
	}
	if err = initializeRecoveryJournalStorage(ctx, f.owner, f.store.instance, f.runtimeRole); err != nil {
		t.Fatal("known bounded append predecessor did not upgrade", err)
	}
	repeated, err := f.store.append(ctx, event)
	if err != nil || !bytes.Equal(repeated.Signature, original.Signature) {
		t.Fatal("known journal upgrade replaced its receipt", err)
	}
	p, _, creator, fact := newRecoveryJournalProducerFixture(t)
	id := strings.Repeat("8", 32)
	tx := recoveryJournalProducerTx(t, p)
	intent, err := creator.stage(ctx, tx, p.org, id, "revoke_identity", fact)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	admin, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(admin)
	if _, err = admin.Exec(ctx, humanChangePreviousProducerSQL); err != nil {
		t.Fatal(err)
	}
	var oid uint32
	if err = admin.QueryRow(ctx, `SELECT 'public.prepare_recovery_journal_intent(uuid,text,text,bytea)'::regprocedure::oid`).Scan(&oid); err != nil {
		t.Fatal(err)
	}
	if err = initializeRecoveryJournalProducer(ctx, admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal("known producer predecessor did not upgrade", err)
	}
	var current string
	var afterOID uint32
	if err = admin.QueryRow(ctx, `SELECT oid,prosrc FROM pg_proc WHERE oid='public.prepare_recovery_journal_intent(uuid,text,text,bytea)'::regprocedure`).Scan(&afterOID, &current); err != nil {
		t.Fatal(err)
	}
	body, err := membershipRecoveryFunctionBody(recoveryJournalProducerSQL, "$prepare$")
	if err != nil || oid != afterOID || body != current {
		t.Fatal("producer upgrade did not retain its object and exact contract", err)
	}
	if err = admin.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	tx = recoveryJournalProducerTx(t, p)
	retry, err := creator.stage(ctx, tx, p.org, id, "revoke_identity", fact)
	if err != nil || !bytes.Equal(retry.Ciphertext, intent.Ciphertext) {
		t.Fatal("producer upgrade changed a committed first intent", err)
	}
}
