package app

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func pendingCredentialFixture(t *testing.T, kind string) (*humanChangesFixture, humanPendingFixture, recoveryJournalRecord, string, recoveryJournalFact) {
	t.Helper()
	f, _ := newHumanApplicationFixture(t)
	g := f.snapshot(t)
	m := humanChangesMembership(t, g, f.p.user)
	pending := humanPendingFixture{p: f.p, store: f.store, creator: f.creator, boot: f.base.boot, user: f.p.user, generation: m.Generation, profile: g.Profile, cursor: f.cursor}
	id := f.p.device
	if kind == "api_key" {
		tx, err := tenantTx(context.Background(), f.p.admin, f.p.org)
		if err != nil {
			t.Fatal(err)
		}
		err = tx.QueryRow(context.Background(), `SELECT id::text FROM public.api_keys WHERE secret_hash=$1`, hash(f.p.key)).Scan(&id)
		rollbackReadmodelWork(tx)
		if err != nil {
			t.Fatal(err)
		}
	}
	// The human proposal holds its slot before the independent credential fact
	// wins the journal position. Its signed rejection must be resolved later.
	commitHumanPending(t, pending, strings.Repeat("a", 32))
	fact := recoveryJournalFact{Version: 1, Organization: f.p.org, TargetType: kind, Target: id}
	record, digest := f.accepted(t, "revoke_identity", fact)
	return f, pending, record, digest, fact
}

func pendingCredentialRevoked(t *testing.T, f *humanChangesFixture, fact recoveryJournalFact) bool {
	t.Helper()
	tx, err := tenantTx(context.Background(), f.p.admin, f.p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var revoked bool
	if fact.TargetType == "device" {
		err = tx.QueryRow(context.Background(), `SELECT status='revoked' FROM public.devices WHERE organization_id=$1 AND id=$2`, fact.Organization, fact.Target).Scan(&revoked)
	} else {
		err = tx.QueryRow(context.Background(), `SELECT revoked_at IS NOT NULL FROM public.api_keys WHERE organization_id=$1 AND id=$2`, fact.Organization, fact.Target).Scan(&revoked)
	}
	if err != nil {
		t.Fatal(err)
	}
	return revoked
}

func TestRecoveryHumanCredentialPendingReplayPreservesHumanDecision(t *testing.T) {
	for _, kind := range []string{"device", "api_key"} {
		t.Run(kind, func(t *testing.T) {
			f, pending, record, digest, fact := pendingCredentialFixture(t, kind)
			beforeRows := humanChangesVersions(t, f)
			_, _, beforeHash, _ := f.state(t)
			originalCursor := f.cursor
			f.base.setCurrentJournalSource(nil)
			replay := &recoveryJournalReplay{source: f.store.client, target: f.target, instance: f.base.instance, signingKey: f.base.signingKey, publicKeys: f.base.publicKeys, decryptionKeys: f.base.erasureKeys}
			pass, _ := replay.batch(context.Background(), 1)
			if pass.Applied != 1 || pass.Cursor.Sequence != record.Sequence || pass.Cursor.Hash != digest || pass.Ready {
				t.Fatal("pending human decision blocked credential replay or opened traffic", pass)
			}
			if !pendingCredentialRevoked(t, f, fact) {
				t.Fatal("accepted credential remained usable")
			}
			if f.base.currentSource != nil {
				t.Fatal("replay changed the configured source")
			}
			revision, event, outcomes := humanPendingState(t, pending)
			if revision != 0 || event != strings.Repeat("a", 32) || outcomes != 0 {
				t.Fatal("credential replay completed or replaced the unrelated human decision", revision, event, outcomes)
			}
			logical, sequence, graphHash, _ := f.state(t)
			if logical != 1 || sequence != record.Sequence || graphHash != beforeHash || !reflect.DeepEqual(beforeRows, humanChangesVersions(t, f)) {
				t.Fatal("credential replay changed the human graph or missed its logical position")
			}
			after := humanApplicationState(t, f)
			if err := f.target.applyRecovery(context.Background(), originalCursor, record, digest, fact); err != nil || humanApplicationState(t, f) != after {
				t.Fatal("exact retry changed pending state or failed", err)
			}
			if disposition, err := f.store.resolveConditionalIntent(context.Background(), event); err != nil || !disposition.Rejected {
				t.Fatal("superseded human proposal could not obtain its independent rejection", err)
			}
			if err := f.store.rejectHumanAuthority(context.Background(), event); err != nil {
				t.Fatal(err)
			}
			if _, event, outcomes := humanPendingState(t, pending); event != "" || outcomes != 1 {
				t.Fatal("human proposal could not complete its separate rejection")
			}
			if !reflect.DeepEqual(beforeRows, humanChangesVersions(t, f)) || !pendingCredentialRevoked(t, f, fact) {
				t.Fatal("resolving the human rejection restored a credential or rewrote human rows")
			}
		})
	}
}

func TestRecoveryHumanCredentialPendingReplayRollsBackDurabilityFailure(t *testing.T) {
	for _, operation := range []string{"wal", "commit"} {
		t.Run(operation, func(t *testing.T) {
			f, pending, record, digest, fact := pendingCredentialFixture(t, "device")
			before := humanApplicationState(t, f)
			original := f.base.pool
			cfg := original.Config()
			tracer := &conditionalDecisionCancel{operation: operation}
			cfg.ConnConfig.Tracer = tracer
			pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			f.base.pool = pool
			if err = f.target.applyRecovery(context.Background(), f.cursor, record, digest, fact); err == nil || tracer.calls.Load() != 1 {
				t.Fatal("durability failure did not reject the credential transaction", err, tracer.calls.Load())
			}
			f.base.pool = original
			if humanApplicationState(t, f) != before || pendingCredentialRevoked(t, f, fact) {
				t.Fatal("failed credential transaction retained data or cursor changes")
			}
			if err = f.apply(t, record, digest, fact); err != nil || !pendingCredentialRevoked(t, f, fact) {
				t.Fatal("credential retry failed", err)
			}
			if revision, event, outcomes := humanPendingState(t, pending); revision != 0 || event == "" || outcomes != 0 {
				t.Fatal("credential retry changed the unrelated pending decision")
			}
		})
	}
}

func TestRecoveryHumanCredentialPendingReplayKeepsBootAndGuardChecks(t *testing.T) {
	f, _, record, digest, fact := pendingCredentialFixture(t, "api_key")
	ctx := context.Background()
	before := humanApplicationState(t, f)
	boot := f.base.boot
	f.base.boot = strings.Repeat("9", 32)
	if err := f.target.applyRecovery(ctx, f.cursor, record, digest, fact); err == nil {
		t.Fatal("foreign boot applied credential")
	}
	f.base.boot = boot
	changed := fact
	changed.Target = f.p.device
	if err := f.target.applyRecovery(ctx, f.cursor, record, digest, changed); err == nil {
		t.Fatal("altered fact applied credential")
	}
	if _, err := f.p.admin.Exec(ctx, `ALTER TABLE public.recovery_human_authority_state DISABLE TRIGGER human_authority_state_no_rewrite`); err != nil {
		t.Fatal(err)
	}
	if err := f.target.applyRecovery(ctx, f.cursor, record, digest, fact); err == nil {
		t.Fatal("damaged human guard was bypassed for credential replay")
	}
	if _, err := f.p.admin.Exec(ctx, `ALTER TABLE public.recovery_human_authority_state ENABLE ALWAYS TRIGGER human_authority_state_no_rewrite`); err != nil {
		t.Fatal(err)
	}
	if humanApplicationState(t, f) != before || pendingCredentialRevoked(t, f, fact) {
		t.Fatal("refused replay changed state")
	}
	if err := f.apply(t, record, digest, fact); err != nil || !pendingCredentialRevoked(t, f, fact) {
		t.Fatal("valid credential could not retry", err)
	}
}
