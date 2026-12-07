package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

type humanApplicationAPI interface {
	initializeHumanApplication(context.Context) error
	applyHumanAuthority(context.Context, recoveryJournalReplayCursor, recoveryJournalRecord, string, recoveryJournalFact) error
}

func requireHumanApplication(t *testing.T, target *recoveryJournalPostgresTarget) humanApplicationAPI {
	t.Helper()
	api, ok := any(target).(humanApplicationAPI)
	if !ok {
		t.Fatal("atomic accepted human decision application is unavailable")
	}
	return api
}
func newHumanApplicationFixture(t *testing.T) (*humanChangesFixture, humanApplicationAPI) {
	t.Helper()
	requireHumanApplication(t, &recoveryJournalPostgresTarget{})
	f := newHumanChangesFixture(t, 64)
	initializeHumanPendingFixture(t, humanPendingFixture{p: f.p, store: f.store, creator: f.creator, boot: f.base.boot, profile: f.graph.Profile, cursor: f.cursor})
	f.base.setCurrentJournalSource(f.store.client)
	api := requireHumanApplication(t, f.base)
	for range 2 {
		if err := api.initializeHumanApplication(context.Background()); err != nil {
			t.Fatal("human application schema did not initialize or resume", err)
		}
	}
	t.Cleanup(func() {
		if _, err := f.p.admin.Exec(context.Background(), `DROP TABLE IF EXISTS public.recovery_human_authority_application; DROP FUNCTION IF EXISTS public.guard_recovery_human_application(),public.finish_recovery_human_application()`); err != nil {
			t.Error(err)
		}
	})
	return f, api
}
func stageHumanApplication(t *testing.T, f *humanChangesFixture) (recoveryJournalRecord, string, recoveryJournalFact) {
	t.Helper()
	ctx := context.Background()
	g := f.snapshot(t)
	p := humanChangesPrincipal(t, g, f.p.user)
	p.DisplayName = "Accepted synthetic decision"
	p.Language = "fr"
	fact := f.fact(t, g, 0, []humanDeltaTestChange{{Kind: "principal", Key: p.ID, Principal: &p}})
	tx, version, err := f.store.beginHumanAuthority(ctx, f.base.boot)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	f.next++
	id := fmt.Sprintf("a993%028x", f.next)
	event, err := f.creator.stageAtHead(ctx, tx, f.p.org, id, "human_change", fact, f.cursor)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.store.holdHumanAuthority(ctx, tx, f.base.boot, event, version); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	delivery, err := f.store.send(ctx, id)
	if err != nil || !delivery.Saved {
		t.Fatal("pending decision was not accepted independently", err)
	}
	hash, err := verifyRecoveryJournalRecord(f.base.publicKeys[delivery.Record.SigningKey], delivery.Record.SigningKey, f.base.instance, f.cursor.Sequence+1, f.cursor.Hash, delivery.Record)
	if err != nil {
		t.Fatal(err)
	}
	return delivery.Record, hash, fact
}
func humanApplicationState(t *testing.T, f *humanChangesFixture) string {
	t.Helper()
	tx, err := f.base.begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(context.Background(), `SELECT set_config('milvago.organization_id',$1,true)`, f.p.org); err != nil {
		t.Fatal(err)
	}
	var value string
	err = tx.QueryRow(context.Background(), `SELECT jsonb_build_array(
 (SELECT to_jsonb(c) FROM public.recovery_journal_checkpoint c WHERE singleton),
 (SELECT to_jsonb(s) FROM public.recovery_human_authority_state s WHERE singleton),
 (SELECT to_jsonb(h) FROM public.recovery_human_changes_state h WHERE singleton),
 (SELECT jsonb_agg(to_jsonb(o) ORDER BY event_id) FROM public.recovery_human_authority_outcomes o),
 (SELECT count(*) FROM public.recovery_human_authority_application),
 (SELECT jsonb_agg(jsonb_build_array(id,display_name,language) ORDER BY id) FROM public.users))::text`).Scan(&value)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestRecoveryHumanApplicationAcceptedDecisionIsAtomicAndRetryNeedsNoNetwork(t *testing.T) {
	f, api := newHumanApplicationFixture(t)
	record, digest, fact := stageHumanApplication(t, f)
	before := humanChangesVersions(t, f)
	if err := api.applyHumanAuthority(context.Background(), f.cursor, record, digest, fact); err != nil {
		t.Fatal("accepted pending decision was not applied", err)
	}
	after := humanChangesVersions(t, f)
	changed := 0
	for id, v := range before {
		if after[id] != v {
			changed++
			if id != "u/"+f.p.user {
				t.Error("unrelated human row rewritten", id)
			}
		}
	}
	if changed != 1 {
		t.Fatal("wrong number of changed human rows", changed)
	}
	var outcome, pending string
	var physical, logical, permits int64
	var seq uint64
	err := f.p.admin.QueryRow(context.Background(), `SELECT coalesce(s.pending_event,''),s.revision,h.revision,h.sequence,
 (SELECT outcome FROM public.recovery_human_authority_outcomes WHERE event_id=$1),
 (SELECT count(*) FROM public.recovery_human_authority_application)
 FROM public.recovery_human_authority_state s CROSS JOIN public.recovery_human_changes_state h WHERE s.singleton AND h.singleton`, record.Envelope.EventID).Scan(&pending, &physical, &logical, &seq, &outcome, &permits)
	if err != nil || pending != "" || physical != 1 || logical != 1 || seq != record.Sequence || outcome != "applied" || permits != 0 {
		t.Fatal("graph, outcome and clocks did not commit together", err, pending, physical, logical, seq, outcome, permits)
	}
	state := humanApplicationState(t, f)
	f.base.setCurrentJournalSource(nil)
	for range 2 {
		if err = api.applyHumanAuthority(context.Background(), f.cursor, record, digest, fact); err != nil || humanApplicationState(t, f) != state {
			t.Fatal("exact applied retry changed authority or needed the network", err)
		}
	}
}

func TestRecoveryHumanApplicationRefusesWrongBootAlteredFactAndMissingSource(t *testing.T) {
	f, api := newHumanApplicationFixture(t)
	record, digest, fact := stageHumanApplication(t, f)
	before := humanApplicationState(t, f)
	changed := fact
	var delta map[string]any
	if json.Unmarshal([]byte(changed.HumanChange), &delta) != nil {
		t.Fatal("invalid fixture delta")
	}
	delta["revision"] = float64(8)
	wire, _ := json.Marshal(delta)
	changed.HumanChange = string(wire)
	if err := api.applyHumanAuthority(context.Background(), f.cursor, record, digest, changed); err == nil {
		t.Fatal("changed supplied fact applied")
	}
	other := *f.base
	other.boot = strings.Repeat("9", 32)
	if err := requireHumanApplication(t, &other).applyHumanAuthority(context.Background(), f.cursor, record, digest, fact); err == nil {
		t.Fatal("foreign boot applied pending decision")
	}
	f.base.setCurrentJournalSource(nil)
	if err := api.applyHumanAuthority(context.Background(), f.cursor, record, digest, fact); err == nil {
		t.Fatal("new application succeeded without independent acceptance source")
	}
	if humanApplicationState(t, f) != before {
		t.Fatal("refused application mutated pending authority")
	}
	f.base.setCurrentJournalSource(f.store.client)
	if err := api.applyHumanAuthority(context.Background(), f.cursor, record, digest, fact); err != nil {
		t.Fatal("refusal poisoned legitimate retry", err)
	}
}

func TestRecoveryHumanApplicationPermitCannotSurviveCommitOrBeUsedByRuntime(t *testing.T) {
	f, _ := newHumanApplicationFixture(t)
	record, digest, _ := stageHumanApplication(t, f)
	before := humanApplicationState(t, f)
	tx, err := f.base.begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	_, err = tx.Exec(context.Background(), `INSERT INTO public.recovery_human_authority_application(instance,boot,event_id,sequence,record_hash,transaction_id) VALUES($1,$2,$3,$4,decode($5,'hex'),pg_current_xact_id())`, f.base.instance, f.base.boot, record.Envelope.EventID, record.Sequence, digest)
	if err != nil {
		t.Fatal("owner could not prepare the exact transient application", err)
	}
	if err = tx.Commit(context.Background()); err == nil {
		t.Fatal("uncompleted application permit survived transaction commit")
	}
	if humanApplicationState(t, f) != before {
		t.Fatal("failed permit commit changed authority")
	}
	runtime, err := f.p.a.db.BeginTx(context.Background(), pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(runtime)
	if _, err = runtime.Exec(context.Background(), `SELECT * FROM public.recovery_human_authority_application`); err == nil {
		t.Fatal("runtime could read private application permits")
	}
}
