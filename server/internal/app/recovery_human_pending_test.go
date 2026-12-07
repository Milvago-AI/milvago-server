package app

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed recovery_human_authority_pending.sql
var humanPendingTestSQL string

type humanPendingProtocol interface {
	initializeHumanAuthority(context.Context) error
	beginHumanAuthority(context.Context, string) (pgx.Tx, int64, error)
	holdHumanAuthority(context.Context, pgx.Tx, string, recoveryJournalEnvelope, int64) error
	rejectHumanAuthority(context.Context, string) error
}

func requireHumanPending(t *testing.T, store *recoveryJournalIntentStore) humanPendingProtocol {
	t.Helper()
	value, ok := any(store).(humanPendingProtocol)
	if !ok {
		t.Fatal("durable human authority pending fence is unavailable")
	}
	return value
}

var humanPendingTables = []string{"app_config", "organizations", "users", "memberships", "roles", "settings", "ldap_directories", "sso_domains"}

type humanPendingFixture struct {
	p                               *projectionFixture
	store                           *recoveryJournalIntentStore
	creator                         *recoveryJournalIntentCreator
	boot, user, generation, profile string
	cursor                          recoveryJournalReplayCursor
}

func newHumanPendingFixture(t *testing.T) humanPendingFixture {
	t.Helper()
	requireHumanPending(t, &recoveryJournalIntentStore{})
	p, store, creator, base, user, generation, profile := membershipRevocationFixture(t)
	tx := mustRecoveryCheckpointTransaction(t, base)
	defer rollbackReadmodelWork(tx)
	var cursor recoveryJournalReplayCursor
	var boot string
	if err := tx.QueryRow(context.Background(), `SELECT sequence,encode(record_hash,'hex'),boot FROM public.recovery_journal_checkpoint WHERE singleton`).Scan(&cursor.Sequence, &cursor.Hash, &boot); err != nil {
		t.Fatal(err)
	}
	rollbackReadmodelWork(tx)
	return humanPendingFixture{p, store, creator, boot, user, generation, profile, cursor}
}

func initializeHumanPendingFixture(t *testing.T, f humanPendingFixture) {
	t.Helper()
	t.Cleanup(func() {
		ctx := context.Background()
		for _, table := range humanPendingTables {
			if _, err := f.p.admin.Exec(ctx, `DROP TRIGGER IF EXISTS recovery_human_authority_write ON public.`+pgx.Identifier{table}.Sanitize()); err != nil {
				t.Error(err)
			}
		}
		if _, err := f.p.admin.Exec(ctx, `DROP TABLE IF EXISTS public.recovery_human_authority_outcomes,public.recovery_human_authority_state;
   DROP FUNCTION IF EXISTS public.guard_recovery_human_authority_state(),public.guard_recovery_human_authority_outcome(),public.require_recovery_human_authority_write()`); err != nil {
			t.Error(err)
		}
	})
	for range 2 {
		if err := requireHumanPending(t, f.store).initializeHumanAuthority(context.Background()); err != nil {
			t.Fatal("pending schema did not initialize or resume", err)
		}
	}
}

func humanPendingState(t *testing.T, f humanPendingFixture) (int64, string, int) {
	t.Helper()
	var revision int64
	var event string
	var outcomes int
	if err := f.p.admin.QueryRow(context.Background(), `SELECT revision,coalesce(pending_event,''),(SELECT count(*) FROM public.recovery_human_authority_outcomes) FROM public.recovery_human_authority_state WHERE singleton`).Scan(&revision, &event, &outcomes); err != nil {
		t.Fatal(err)
	}
	return revision, event, outcomes
}

func stageHumanPending(t *testing.T, f humanPendingFixture, id string) (pgx.Tx, recoveryJournalEnvelope, int64) {
	t.Helper()
	ctx := context.Background()
	tx, revision, err := requireHumanPending(t, f.store).beginHumanAuthority(ctx, f.boot)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rollbackReadmodelWork(tx) })
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, f.p.org); err != nil {
		t.Fatal(err)
	}
	fact := membershipRevocationFact(t, f.p.org, f.user, f.profile, f.generation)
	event, err := f.creator.stageAtHead(ctx, tx, f.p.org, id, "revoke_identity", fact, f.cursor)
	if err != nil {
		t.Fatal(err)
	}
	return tx, event, revision
}

func commitHumanPending(t *testing.T, f humanPendingFixture, id string) recoveryJournalEnvelope {
	t.Helper()
	tx, event, version := stageHumanPending(t, f, id)
	if err := requireHumanPending(t, f.store).holdHumanAuthority(context.Background(), tx, f.boot, event, version); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	return event
}

func humanPendingNoop(t *testing.T, pool *pgxpool.Pool, org, table string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, org); err != nil {
		return err
	}
	column := "organization_id"
	if table == "app_config" {
		column = "singleton"
	}
	if table == "organizations" || table == "users" || table == "devices" {
		column = "id"
	}
	_, err = tx.Exec(ctx, `UPDATE ONLY public.`+pgx.Identifier{table}.Sanitize()+` SET `+pgx.Identifier{column}.Sanitize()+`=`+pgx.Identifier{column}.Sanitize()+` WHERE false`)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func humanPendingPeerPool(t *testing.T, p *projectionFixture) *pgxpool.Pool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	config := p.admin.Config()
	config.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err = pool.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	return pool
}

func TestRecoveryHumanPendingPersistsAndBlocksAllAuthorityWriteOrigins(t *testing.T) {
	f := newHumanPendingFixture(t)
	initializeHumanPendingFixture(t, f)
	event := commitHumanPending(t, f, strings.Repeat("c", 32))
	for _, table := range humanPendingTables {
		t.Run(table, func(t *testing.T) {
			err := humanPendingNoop(t, f.p.admin, f.p.org, table)
			var denied *pgconn.PgError
			if !errors.As(err, &denied) || denied.Code != "42501" {
				t.Fatal("owner bypassed durable pending decision", err)
			}
		})
	}
	for _, table := range []string{"users", "memberships"} {
		err := humanPendingNoop(t, f.p.a.db, f.p.org, table)
		var denied *pgconn.PgError
		if !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatal("runtime bypassed durable pending decision", table, err)
		}
	}
	if _, err := f.p.admin.Exec(context.Background(), `CREATE FUNCTION public.synthetic_human_pending_write() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$BEGIN UPDATE ONLY public.memberships SET role=role WHERE false; END$$`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := f.p.admin.Exec(context.Background(), `DROP FUNCTION public.synthetic_human_pending_write()`); err != nil {
			t.Error(err)
		}
	})
	tx := recoveryJournalProducerTx(t, f.p)
	if _, err := tx.Exec(context.Background(), `SELECT public.synthetic_human_pending_write()`); err == nil {
		t.Fatal("SECURITY DEFINER became an authority bypass")
	}
	rollbackReadmodelWork(tx)
	if err := humanPendingNoop(t, f.p.admin, f.p.org, "devices"); err != nil {
		t.Fatal("pending human authority blocked unrelated business statement", err)
	}
	version, pending, count := humanPendingState(t, f)
	if version != 0 || pending != event.EventID || count != 0 {
		t.Fatal("pending state changed without verified disposition", version, pending, count)
	}
	if _, exists := membershipRevocationGeneration(t, f.p, f.user); !exists {
		t.Fatal("staging conditional decision applied it before acceptance")
	}
}

func TestRecoveryHumanPendingVerifiedRejectionClearsAtomicallyAndOldRetryCannotClearNewDecision(t *testing.T) {
	f := newHumanPendingFixture(t)
	initializeHumanPendingFixture(t, f)
	ctx := context.Background()
	first := commitHumanPending(t, f, strings.Repeat("c", 32))
	other := strings.Repeat("d", 32)
	if _, err := f.store.stage(ctx, other, "revoke_identity", recoveryJournalFact{Version: 1, Organization: f.p.org, TargetType: "device", Target: f.p.device}); err != nil {
		t.Fatal(err)
	}
	if result, err := f.store.send(ctx, other); err != nil || !result.Saved {
		t.Fatal(err)
	}
	if result, err := f.store.resolveConditionalIntent(ctx, first.EventID); err != nil || !result.Rejected {
		t.Fatal("real signed rejection was not persisted", err)
	}
	original, _, evidence := readConditionalDisposition(t, f.p, f.store, first.EventID)
	config := f.p.admin.Config()
	config.MaxConns = 1
	tracer := &conditionalDecisionCancel{operation: "commit"}
	config.ConnConfig.Tracer = tracer
	faultPool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(faultPool.Close)
	fault := *f.store
	fault.pool = faultPool
	if err := requireHumanPending(t, &fault).rejectHumanAuthority(ctx, first.EventID); err == nil {
		t.Fatal("failed commit released human authority")
	}
	if tracer.calls.Load() != 1 {
		t.Fatal("disposition fault did not reach COMMIT", tracer.calls.Load())
	}
	_, pending, count := humanPendingState(t, f)
	if pending != first.EventID || count != 0 {
		t.Fatal("outcome and pending were not rolled back together", pending, count)
	}
	if err := requireHumanPending(t, f.store).rejectHumanAuthority(ctx, first.EventID); err != nil {
		t.Fatal(err)
	}
	_, pending, count = humanPendingState(t, f)
	if pending != "" || count != 1 {
		t.Fatal("verified rejection did not finish one decision", pending, count)
	}
	if err := humanPendingNoop(t, f.p.admin, f.p.org, "users"); err != nil {
		t.Fatal("verified rejection did not restore writes", err)
	}
	second := commitHumanPending(t, f, strings.Repeat("e", 32))
	offline := &dispositionOffline{}
	client := *f.store.client
	httpClient := *client.http
	httpClient.Transport = offline
	client.http = &httpClient
	restarted := *f.store
	restarted.client = &client
	if err := requireHumanPending(t, &restarted).rejectHumanAuthority(ctx, first.EventID); err != nil {
		t.Fatal("immutable outcome did not survive offline retry", err)
	}
	_, pending, count = humanPendingState(t, f)
	if pending != second.EventID || count != 1 || offline.calls.Load() != 0 {
		t.Fatal("old completion released new decision or contacted journal", pending, count, offline.calls.Load())
	}
	after, receipt, saved := readConditionalDisposition(t, f.p, f.store, first.EventID)
	if !bytes.Equal(original, after) || receipt != nil || !bytes.Equal(evidence, saved) {
		t.Fatal("retry rewrote first decision or evidence")
	}
	if _, err := f.p.admin.Exec(ctx, `UPDATE public.recovery_human_authority_outcomes SET outcome='rejected'`); err == nil {
		t.Fatal("owner rewrote immutable authority outcome")
	}
}

func TestRecoveryHumanPendingAcceptedReceiptAndRestrictedSenderCannotRelease(t *testing.T) {
	f := newHumanPendingFixture(t)
	initializeHumanPendingFixture(t, f)
	ctx := context.Background()
	event := commitHumanPending(t, f, strings.Repeat("c", 32))
	if result, err := f.store.resolveConditionalIntent(ctx, event.EventID); err != nil || !result.Saved || result.Record.Sequence == 0 {
		t.Fatal("accepted fixture decision lacks signed receipt", err)
	}
	if err := requireHumanPending(t, f.store).rejectHumanAuthority(ctx, event.EventID); err == nil {
		t.Fatal("accepted receipt was misused to release human authority without application")
	}
	pool, _ := newRestrictedRecoverySenderFixture(t, f.p)
	sender := *f.store
	sender.pool = pool
	sender.sender = true
	sender.keyID = ""
	sender.decryptionKeys = nil
	if err := requireHumanPending(t, &sender).rejectHumanAuthority(ctx, event.EventID); err == nil {
		t.Fatal("sender became authority controller")
	}
	if err := requireHumanPending(t, &sender).initializeHumanAuthority(ctx); err == nil {
		t.Fatal("sender initialized human authority")
	}
	for _, table := range []string{"recovery_human_authority_state", "recovery_human_authority_outcomes"} {
		if _, err := pool.Exec(ctx, `SELECT * FROM public.`+pgx.Identifier{table}.Sanitize()); err == nil {
			t.Fatal("restricted sender read private authority state", table)
		}
	}
	if _, err := f.p.admin.Exec(ctx, `UPDATE public.recovery_human_authority_state SET pending_event=NULL,pending_hash=NULL,pending_revision=NULL,pending_boot=NULL`); err == nil {
		t.Fatal("owner cleared pending without immutable disposition")
	}
	_, pending, count := humanPendingState(t, f)
	if pending != event.EventID || count != 0 {
		t.Fatal("accepted decision changed state without application", pending, count)
	}
}

func TestRecoveryHumanPendingLocksBeforeAuthorityReadsAndRollsBackChangedVersion(t *testing.T) {
	f := newHumanPendingFixture(t)
	initializeHumanPendingFixture(t, f)
	ctx := context.Background()
	peer := humanPendingPeerPool(t, f.p)
	tx, event, version := stageHumanPending(t, f, strings.Repeat("c", 32))
	if err := humanPendingNoop(t, peer, f.p.org, "users"); err == nil {
		t.Fatal("concurrent authority write passed decision snapshot lock")
	}
	if _, err := tx.Exec(ctx, `UPDATE ONLY public.users SET display_name=display_name WHERE false`); err != nil {
		t.Fatal(err)
	}
	if err := requireHumanPending(t, f.store).holdHumanAuthority(ctx, tx, f.boot, event, version); err == nil {
		t.Fatal("authority changed after snapshot but stale decision was staged")
	}
	rollbackReadmodelWork(tx)
	current, pending, count := humanPendingState(t, f)
	if current != 0 || pending != "" || count != 0 {
		t.Fatal("failed decision left version, pending or outcome", current, pending, count)
	}
	verify, err := f.store.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(verify)
	var exists bool
	if err := verify.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.recovery_journal_intents WHERE instance=$1 AND event_id=$2)`, f.store.instance, event.EventID).Scan(&exists); err != nil || exists {
		t.Fatal("failed decision retained intent outside its transaction", err)
	}
	rollbackReadmodelWork(verify)
	if wrong, _, err := requireHumanPending(t, f.store).beginHumanAuthority(ctx, strings.Repeat("f", 32)); err == nil {
		rollbackReadmodelWork(wrong)
		t.Fatal("foreign boot entered authority transaction")
	}
	if err := humanPendingNoop(t, f.p.admin, f.p.org, "users"); err != nil {
		t.Fatal("decision rollback leaked authority lock", err)
	}
}

func TestRecoveryHumanPendingSchemaContractAndDriftAreRefused(t *testing.T) {
	// Capture PostgreSQL's actual CHECK expression spelling before the capability
	// assertion, so the same immutable test also runs against the previous binary.
	p, store, creator, base, user, generation, profile := membershipRevocationFixture(t)
	for _, kind := range []string{"state", "outcomes"} {
		name := "recovery_human_authority_" + kind
		_, tail, ok := strings.Cut(humanPendingTestSQL, "CREATE TABLE public."+name+" (")
		if !ok {
			t.Fatal("missing contract table")
		}
		definition, _, ok := strings.Cut(tail, ";\nALTER TABLE")
		if !ok {
			t.Fatal("missing contract end")
		}
		tx, err := p.admin.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer rollbackReadmodelWork(tx)
			if err := boundStorageTransaction(context.Background(), tx); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(context.Background(), "CREATE TEMP TABLE human_pending_contract ("+definition+" ON COMMIT DROP"); err != nil {
				t.Fatal(err)
			}
			var expressions []string
			if err := tx.QueryRow(context.Background(), `SELECT array_agg(pg_get_expr(conbin,conrelid) ORDER BY pg_get_expr(conbin,conrelid)) FROM pg_constraint WHERE conrelid='pg_temp.human_pending_contract'::regclass AND contype='c'`).Scan(&expressions); err != nil {
				t.Fatal(err)
			}
			wire, _ := json.Marshal(expressions)
			t.Log("HUMAN-PENDING-CONTRACT", kind, string(wire))
		}()
	}
	requireHumanPending(t, store)
	f := humanPendingFixture{p: p, store: store, creator: creator, boot: base.boot, user: user, generation: generation, profile: profile}
	initializeHumanPendingFixture(t, f)
	if _, err := p.admin.Exec(context.Background(), `ALTER TABLE public.memberships DISABLE TRIGGER recovery_human_authority_write`); err != nil {
		t.Fatal(err)
	}
	if tx, _, err := requireHumanPending(t, store).beginHumanAuthority(context.Background(), base.boot); err == nil {
		rollbackReadmodelWork(tx)
		t.Fatal("disabled authority guard was accepted")
	}
	if err := requireHumanPending(t, store).initializeHumanAuthority(context.Background()); err == nil {
		t.Fatal("initializer silently repaired disabled authority guard")
	}
	if _, err := p.admin.Exec(context.Background(), `ALTER TABLE public.memberships ENABLE ALWAYS TRIGGER recovery_human_authority_write`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(context.Background(), `ALTER TABLE public.recovery_human_authority_state DROP CONSTRAINT recovery_human_authority_state_revision_check; ALTER TABLE public.recovery_human_authority_state ADD CHECK(revision>=-1)`); err != nil {
		t.Fatal(err)
	}
	if tx, _, err := requireHumanPending(t, store).beginHumanAuthority(context.Background(), base.boot); err == nil {
		rollbackReadmodelWork(tx)
		t.Fatal("weakened authority CHECK was accepted")
	}
}
