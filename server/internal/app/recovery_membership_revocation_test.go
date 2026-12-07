package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
)

func membershipRevocationFact(t *testing.T, org, user, profile, generation string) recoveryJournalFact {
	t.Helper()
	wire, err := json.Marshal(map[string]any{"v": 1, "organization": org, "target_type": "membership", "target": user, "profile": profile, "membership_generation": generation})
	if err != nil {
		t.Fatal(err)
	}
	var fact recoveryJournalFact
	if err = json.Unmarshal(wire, &fact); err != nil || !fact.valid("revoke_identity") {
		t.Fatal("generation-bound membership revocation is unavailable", err)
	}
	return fact
}

func requireMembershipRevocation(t *testing.T) {
	t.Helper()
	membershipRevocationFact(t, "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444")
}

func membershipRevocationFixture(t *testing.T) (*projectionFixture, *recoveryJournalIntentStore, *recoveryJournalIntentCreator, *recoveryJournalPostgresTarget, string, string, string) {
	t.Helper()
	requireMembershipRevocation(t)
	p, store, base, target, cursor, genesis, _ := recoveryHumanRestoreFixture(t, 0)
	if err := recoveryHumanRestoreApply(t, base, target, cursor, genesis); err != nil {
		t.Fatal(err)
	}
	_, _, creator, _ := recoveryJournalProducerOnFixture(t, p, store, recoveryJournalFact{Version: 1, Organization: p.org, TargetType: "device", Target: p.device})
	p.a.recoveryJournal = &recoveryJournalMutationAuthority{creator: creator, client: store.client}
	var id, generation, profile string
	if err := p.admin.QueryRow(context.Background(), `SELECT u.id::text,m.recovery_generation::text FROM public.users u JOIN public.memberships m ON m.user_id=u.id WHERE u.subject='projection-viewer' AND m.organization_id=$1`, p.org).Scan(&id, &generation); err != nil {
		t.Fatal(err)
	}
	if err := p.admin.QueryRow(context.Background(), `SELECT epoch::text FROM public.membership_recovery_profile WHERE singleton`).Scan(&profile); err != nil {
		t.Fatal(err)
	}
	base.applyFact = applyRecoveryJournalCredentialRevocation
	return p, store, creator, base, id, generation, profile
}

func membershipRevocationIntent(t *testing.T, base *recoveryJournalPostgresTarget) (string, recoveryJournalEnvelope) {
	t.Helper()
	ctx := context.Background()
	tx := mustRecoveryCheckpointTransaction(t, base)
	defer rollbackReadmodelWork(tx)
	rows, err := tx.Query(ctx, `SELECT event_id,CASE WHEN octet_length(envelope)<=65536 THEN envelope END FROM ONLY public.recovery_journal_intents WHERE instance=$1 AND convert_from(envelope,'UTF8')::jsonb->>'kind'='revoke_identity' ORDER BY event_id LIMIT 2`, base.instance)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var id string
	var event recoveryJournalEnvelope
	count := 0
	for rows.Next() {
		var wire []byte
		if err = rows.Scan(&id, &wire); err != nil {
			t.Fatal(err)
		}
		if err = decodeRecoveryJournalJSON(wire, &event); err != nil {
			t.Fatal(err)
		}
		count++
	}
	if rows.Err() != nil || count != 1 {
		t.Fatal("membership removal did not retain exactly one immutable intent", count, rows.Err())
	}
	return id, event
}

func membershipRevocationGeneration(t *testing.T, p *projectionFixture, id string) (string, bool) {
	t.Helper()
	var generation string
	err := p.admin.QueryRow(context.Background(), `SELECT recovery_generation::text FROM public.memberships WHERE organization_id=$1 AND user_id=$2`, p.org, id).Scan(&generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return generation, true
}

type membershipLostReply struct {
	transport http.RoundTripper
	lost      atomic.Bool
}

func (l *membershipLostReply) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := l.transport.RoundTrip(r)
	if err == nil && r.Method == http.MethodPost && l.lost.CompareAndSwap(false, true) {
		response.Body.Close()
		return nil, errors.New("synthetic membership receipt response loss")
	}
	return response, err
}

func TestRecoveryMembershipRevocationTypedFactKeepsLegacyWireAndRejectsCrossKindFields(t *testing.T) {
	requireMembershipRevocation(t)
	org, user, profile, generation := "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"
	fact := membershipRevocationFact(t, org, user, profile, generation)
	event := recoveryJournalTestEvent()
	event.Kind = "revoke_identity"
	master := bytes.Repeat([]byte{23}, 32)
	sealed, err := sealRecoveryJournalFact(master, event, fact)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := openRecoveryJournalFact(master, sealed)
	if err != nil || opened != fact {
		t.Fatal("membership incarnation was not authenticated", err)
	}
	for _, kind := range []string{"erase_subject", "retention_floor", "admission_floor", "receipt_cutover", "membership_profile", "human_graph_chunk", "human_genesis"} {
		if fact.valid(kind) {
			t.Fatal("membership generation crossed a fact kind", kind)
		}
	}
	encoded, err := json.Marshal(recoveryJournalFact{Version: 1, Organization: org, TargetType: "device", Target: user})
	if err != nil {
		t.Fatal(err)
	}
	expected := `{"v":1,"organization":"` + org + `","target_type":"device","target":"` + user + `"}`
	if string(encoded) != expected {
		t.Fatal("old revocation fact wire changed", string(encoded))
	}
	wire, _ := json.Marshal(fact)
	for _, replacement := range []struct{ from, to string }{
		{generation, "00000000-0000-0000-0000-000000000000"}, {generation, "invalid-generation"}, {profile, "00000000-0000-0000-0000-000000000000"}, {`"membership"`, `"api_key"`}, {`"membership_generation":"` + generation + `"`, `"membership_generation":{"image":"png"}`},
	} {
		var bad recoveryJournalFact
		raw := bytes.Replace(wire, []byte(replacement.from), []byte(replacement.to), 1)
		if decodeRecoveryJournalJSON(raw, &bad) == nil && bad.valid("revoke_identity") {
			t.Fatal("ambiguous membership revocation accepted", string(raw))
		}
	}
}

func TestRecoveryMembershipRevocationReplayIsAtomicAndCannotRemoveAReinvitation(t *testing.T) {
	p, store, creator, base, id, generation, profile := membershipRevocationFixture(t)
	ctx := context.Background()
	fact := membershipRevocationFact(t, p.org, id, profile, generation)
	tx := recoveryJournalProducerTx(t, p)
	eventID := strings.Repeat("9", 32)
	if _, err := creator.stage(ctx, tx, p.org, eventID, "revoke_identity", fact); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	delivery, err := store.send(ctx, eventID)
	if err != nil || !delivery.Saved {
		t.Fatal(err)
	}
	cursor, err := base.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	record := delivery.Record
	digest, err := verifyRecoveryJournalRecord(base.publicKeys[record.SigningKey], record.SigningKey, base.instance, record.Sequence, cursor.Hash, record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `CREATE POLICY synthetic_membership_mask ON public.memberships AS RESTRICTIVE FOR SELECT USING(false)`); err != nil {
		t.Fatal(err)
	}
	if err = base.applyRecovery(ctx, cursor, record, digest, fact); err == nil {
		t.Fatal("masked membership was falsely checkpointed")
	}
	if _, err = p.admin.Exec(ctx, `DROP POLICY synthetic_membership_mask ON public.memberships`); err != nil {
		t.Fatal(err)
	}
	if current, found := membershipRevocationGeneration(t, p, id); !found || current != generation {
		t.Fatal("policy refusal changed membership")
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE public.recovery_journal_checkpoint ADD CONSTRAINT synthetic_membership_replay_fault CHECK(sequence<`+jsonNumber(record.Sequence)+`)`); err != nil {
		t.Fatal(err)
	}
	if err = base.applyRecovery(ctx, cursor, record, digest, fact); err == nil {
		t.Fatal("final checkpoint failure committed membership removal")
	}
	if current, found := membershipRevocationGeneration(t, p, id); !found || current != generation {
		t.Fatal("failed replay lost the original membership", current)
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE public.recovery_journal_checkpoint DROP CONSTRAINT synthetic_membership_replay_fault`); err != nil {
		t.Fatal(err)
	}
	if err = base.applyRecovery(ctx, cursor, record, digest, fact); err != nil {
		t.Fatal(err)
	}
	if _, found := membershipRevocationGeneration(t, p, id); found {
		t.Fatal("signed revocation did not remove restored membership")
	}
	var fresh string
	if err = p.admin.QueryRow(ctx, `INSERT INTO public.memberships(organization_id,user_id,role) VALUES($1,$2,'viewer') RETURNING recovery_generation::text`, p.org, id).Scan(&fresh); err != nil || fresh == generation {
		t.Fatal("reinvitation did not get a new incarnation", err)
	}
	owner := mustRecoveryCheckpointTransaction(t, base)
	defer rollbackReadmodelWork(owner)
	if _, err = owner.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = applyRecoveryJournalCredentialRevocation(ctx, owner, record, fact); err != nil {
		t.Fatal("old revocation was not idempotent", err)
	}
	if err = owner.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if current, found := membershipRevocationGeneration(t, p, id); !found || current != fresh {
		t.Fatal("old revocation removed a fresh reinvitation")
	}
	if Edition == "commercial" {
		t.Run("inherited-authority-is-not-restrictive", func(t *testing.T) {
			child := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			owner, err := p.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(owner)
			if _, err = owner.Exec(ctx, `INSERT INTO public.organizations(id,name,parent_id) VALUES($1,'Synthetic inherited scope',$2);SELECT set_config('milvago.organization_id',$1,true);INSERT INTO public.settings(organization_id) VALUES($1)`, pgx.QueryExecModeSimpleProtocol, child, p.org); err != nil {
				t.Fatal(err)
			}
			if err = seedBuiltinRoles(ctx, owner, child); err != nil {
				t.Fatal(err)
			}
			var childGeneration string
			if err = owner.QueryRow(ctx, `INSERT INTO public.memberships(organization_id,user_id,role) VALUES($1,$2,'viewer') RETURNING recovery_generation::text`, child, id).Scan(&childGeneration); err != nil {
				t.Fatal(err)
			}
			if err = owner.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodDelete, "/api/members/"+id, nil)
			request.SetPathValue("id", id)
			actor := &Session{UserID: p.user, OrganizationID: child, Role: "owner", Permissions: permissionCatalog}
			runtime, err := tenantTx(ctx, p.a.db, child)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(runtime)
			if _, err = runtime.Exec(ctx, `SELECT id FROM public.organizations WHERE id=$1 FOR UPDATE`, child); err != nil {
				t.Fatal(err)
			}
			remover, ok := any(p.a).(interface {
				removeMemberWithRecoveryJournal(http.ResponseWriter, *http.Request, pgx.Tx, *Session, string, string) error
			})
			if !ok {
				t.Fatal("generation-bound membership removal is unavailable")
			}
			err = remover.removeMemberWithRecoveryJournal(httptest.NewRecorder(), request, runtime, actor, id, childGeneration)
			rollbackReadmodelWork(runtime)
			var refusal apiError
			if !errors.As(err, &refusal) || refusal.status != 503 {
				t.Fatal("inherited access used restrictive HTTP ordering", err)
			}
			fact := membershipRevocationFact(t, child, id, profile, childGeneration)
			runtime, err = tenantTx(ctx, p.a.db, child)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(runtime)
			eventID := strings.Repeat("c3", 16)
			if _, err = creator.stage(ctx, runtime, child, eventID, "revoke_identity", fact); err != nil {
				t.Fatal(err)
			}
			if err = runtime.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			delivery, err := store.send(ctx, eventID)
			if err != nil || !delivery.Saved {
				t.Fatal(err)
			}
			cursor, err := base.beginRecovery(ctx)
			if err != nil {
				t.Fatal(err)
			}
			record := delivery.Record
			digest, err := verifyRecoveryJournalRecord(base.publicKeys[record.SigningKey], record.SigningKey, base.instance, record.Sequence, cursor.Hash, record)
			if err != nil {
				t.Fatal(err)
			}
			if err = base.applyRecovery(ctx, cursor, record, digest, fact); !errors.Is(err, errRecoveryJournalFactPending) {
				t.Fatal("inherited access was granted during restrictive replay", err)
			}
			after, err := base.beginRecovery(ctx)
			if err != nil || after != cursor {
				t.Fatal("unsupported inherited change advanced checkpoint", err)
			}
		})
	}
	t.Log("MEMBERSHIP-REVOCATION replay_atomic=true old_incarnation_removed=true reinvitation_preserved=true blocked=true")
}

func jsonNumber(v uint64) string { wire, _ := json.Marshal(v); return string(wire) }

func TestRecoveryMembershipRevocationHTTPKeepsFirstReceiptAcrossLossAndReinvitation(t *testing.T) {
	p, store, creator, base, id, generation, profile := membershipRevocationFixture(t)
	ctx := context.Background()
	// The version is part of the ordinary member response, with no private-table
	// SELECT granted to the API runtime.
	response := p.as("owner", http.MethodGet, "/api/members", nil)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"membership_generation":"`+generation+`"`) {
		t.Fatal("member version is not exposed safely", response.Code, response.Body.String())
	}
	lost := &membershipLostReply{transport: store.client.http.Transport}
	clientCopy := *store.client
	httpCopy := *store.client.http
	httpCopy.Transport = lost
	clientCopy.http = &httpCopy
	p.a.recoveryJournal.client = &clientCopy
	path := "/api/members/" + id
	body := map[string]string{"generation": generation}
	response = p.as("owner", http.MethodDelete, path, body)
	if response.Code != 503 || response.Header().Get("Retry-After") != "2" {
		t.Fatal("lost receipt was acknowledged", response.Code, response.Body.String())
	}
	if _, found := membershipRevocationGeneration(t, p, id); found {
		t.Fatal("local restrictive change was not committed before loss")
	}
	eventID, event := membershipRevocationIntent(t, base)
	opened, err := openRecoveryJournalFact(creator.keys[event.KeyID], event)
	if err != nil || opened != membershipRevocationFact(t, p.org, id, profile, generation) {
		t.Fatal("first intent lost exact membership identity", err)
	}
	var fresh string
	if err = p.admin.QueryRow(ctx, `INSERT INTO public.memberships(organization_id,user_id,role) VALUES($1,$2,'viewer') RETURNING recovery_generation::text`, p.org, id).Scan(&fresh); err != nil || fresh == generation {
		t.Fatal(err)
	}
	for range 2 {
		response = p.as("owner", http.MethodDelete, path, body)
		if response.Code != 200 {
			t.Fatal("authorized retry did not confirm the first decision", response.Code, response.Body.String())
		}
	}
	if current, found := membershipRevocationGeneration(t, p, id); !found || current != fresh {
		t.Fatal("HTTP retry removed the new membership")
	}
	if afterID, after := membershipRevocationIntent(t, base); afterID != eventID || !bytes.Equal(after.Ciphertext, event.Ciphertext) {
		t.Fatal("retry changed the first ciphertext")
	}
	if progress, err := store.deliverOldest(ctx); err != nil || !progress {
		t.Fatal("sender did not persist the original receipt", err)
	}
	var audits int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='member.remove' AND target=$2`, p.org, id).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("retry repeated removal audit", audits, err)
	}
	t.Log("MEMBERSHIP-REVOCATION http_lost_reply_safe=true first_ciphertext=true fresh_membership_preserved=true one_audit=true")
}

func TestRecoveryMembershipRevocationHTTPRejectsStaleVersionAndRollsBackStagingFault(t *testing.T) {
	p, store, _, base, id, generation, _ := membershipRevocationFixture(t)
	ctx := context.Background()
	path := "/api/members/" + id
	for _, body := range []any{nil, map[string]string{"generation": "99999999-9999-4999-8999-999999999999"}, map[string]any{"generation": map[string]string{"image": "png"}}} {
		response := p.as("owner", http.MethodDelete, path, body)
		if response.Code != 400 && response.Code != 409 && response.Code != 428 {
			t.Fatal("missing or stale version removed authority", response.Code, response.Body.String())
		}
		if current, found := membershipRevocationGeneration(t, p, id); !found || current != generation {
			t.Fatal("invalid version changed membership")
		}
	}
	if response := p.as("reporter", http.MethodDelete, path, map[string]string{"generation": generation}); response.Code != 403 {
		t.Fatal("unauthorized removal reached journal", response.Code)
	}
	saved := p.a.recoveryJournal
	p.a.recoveryJournal = &recoveryJournalMutationAuthority{}
	if response := p.as("owner", http.MethodDelete, path, map[string]string{"generation": generation}); response.Code != 503 {
		t.Fatal("invalid authority fell back to unjournaled removal", response.Code)
	}
	p.a.recoveryJournal = saved
	runtime := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	if _, err := p.admin.Exec(ctx, `REVOKE EXECUTE ON FUNCTION public.prepare_recovery_journal_intent(uuid,text,text,bytea) FROM `+runtime); err != nil {
		t.Fatal(err)
	}
	response := p.as("owner", http.MethodDelete, path, map[string]string{"generation": generation})
	if response.Code != 503 {
		t.Fatal("failed staging was acknowledged", response.Code, response.Body.String())
	}
	if current, found := membershipRevocationGeneration(t, p, id); !found || current != generation {
		t.Fatal("staging fault committed the local removal")
	}
	if _, err := p.admin.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.prepare_recovery_journal_intent(uuid,text,text,bytea) TO `+runtime); err != nil {
		t.Fatal(err)
	}
	tx := mustRecoveryCheckpointTransaction(t, base)
	defer rollbackReadmodelWork(tx)
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.recovery_journal_intents WHERE instance=$1 AND convert_from(envelope,'UTF8')::jsonb->>'kind'='revoke_identity'`, base.instance).Scan(&count); err != nil || count != 0 {
		t.Fatal("refused removal left an intent", count, err)
	}
	rollbackReadmodelWork(tx)
	if progress, err := store.deliverOldest(ctx); err != nil || progress {
		t.Fatal("refused removal was published", err)
	}
}
