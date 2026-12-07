package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestRecoveryHumanPendingBootCannotChangeBetweenAuthorizationAndCommit(t *testing.T) {
	f := newHumanPendingFixture(t)
	initializeHumanPendingFixture(t, f)
	ctx := context.Background()
	otherStore := *f.store
	otherStore.pool = humanPendingPeerPool(t, f.p)
	tx, event, version := stageHumanPending(t, f, strings.Repeat("c", 32))
	peer, err := otherStore.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(peer)
	_, changed := peer.Exec(ctx, `UPDATE ONLY public.recovery_journal_checkpoint SET boot=$1 WHERE singleton`, strings.Repeat("f", 32))
	rollbackReadmodelWork(peer)
	var busy *pgconn.PgError
	if !errors.As(changed, &busy) || busy.Code != "55P03" {
		t.Error("another controller changed the boot while authorization and its pending commit were in progress", changed)
	}
	if err := requireHumanPending(t, f.store).holdHumanAuthority(ctx, tx, f.boot, event, version); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// Schema activation must also refuse an ordinary serving checkpoint. The
	// fixture changes only local metadata, then restores its closed boot state.
	open, err := f.store.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(open)
	tag, err := open.Exec(ctx, `UPDATE ONLY public.recovery_journal_checkpoint SET blocked=false WHERE singleton`)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("fixture did not open its checkpoint", err)
	}
	if err = open.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := requireHumanPending(t, f.store).initializeHumanAuthority(ctx); err == nil {
		t.Fatal("private schema initializer accepted a serving checkpoint")
	}
	closed, err := f.store.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(closed)
	if _, err = closed.Exec(ctx, `UPDATE ONLY public.recovery_journal_checkpoint SET blocked=true WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	if err = closed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	_, pending, count := humanPendingState(t, f)
	if pending != event.EventID || count != 0 {
		t.Fatal("boot checks changed unresolved authority", pending, count)
	}
	if changed != nil {
		t.Log("HUMAN-PENDING-BOOT concurrent_boot_change_refused=true activation_requires_closed_checkpoint=true")
	}
}

func TestRecoveryHumanPendingPartialAuthorityCannotEnableLegacyServing(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	config := Config{Role: RoleAPI, RuntimeRole: p.a.config.RuntimeRole, DatabaseURL: p.a.config.DatabaseURL}
	cases := []struct{ kind, name string }{
		{"table", "recovery_human_authority_outcomes"},
		{"table", "recovery_human_authority_state"},
		{"table", "recovery_human_genesis_binding"},
		{"table", "recovery_human_replay_cache"},
		{"table", "recovery_journal_checkpoint"},
		{"table", "recovery_journal_human_genesis"},
		{"table", "recovery_journal_identity"},
		{"table", "recovery_journal_intents"},
		{"table", "recovery_journal_membership_profile"},
		{"table", "recovery_journal_profile_rejections"},
		{"table", "recovery_journal_records"},
		{"table", "recovery_membership_binding"},
		{"function", "capture_recovery_journal_human_genesis"},
		{"function", "capture_recovery_journal_membership_profile"},
		{"function", "guard_recovery_human_authority_outcome"},
		{"function", "guard_recovery_human_authority_state"},
		{"function", "prepare_recovery_journal_intent"},
		{"function", "recovery_journal_boot_proof"},
		{"function", "recovery_journal_instance_matches"},
		{"function", "recovery_journal_intent_status"},
		{"function", "recovery_journal_membership_epoch"},
		{"function", "recovery_journal_retention_floor"},
		{"function", "refuse_recovery_human_genesis_binding_change"},
		{"function", "refuse_recovery_human_replay_cache_change"},
		{"function", "refuse_recovery_journal_rewrite"},
		{"function", "refuse_recovery_membership_binding_change"},
		{"function", "require_recovery_human_authority_write"},
		{"function", "require_recovery_intent_producer_context"},
		{"function", "require_recovery_journal_append"},
		{"function", "require_recovery_journal_intent_immutability"},
		{"function", "require_recovery_profile_rejection"},
	}
	for _, item := range cases {
		t.Run(item.kind+"/"+item.name, func(t *testing.T) {
			qualified := pgx.Identifier{"public", item.name}.Sanitize()
			create := "CREATE TABLE " + qualified + " (marker boolean)"
			drop := "DROP TABLE " + qualified
			if item.kind == "function" {
				create = "CREATE FUNCTION " + qualified + "(integer) RETURNS boolean LANGUAGE sql AS 'SELECT true'"
				drop = "DROP FUNCTION " + qualified + "(integer)"
			}
			if _, err := p.admin.Exec(ctx, create); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := p.admin.Exec(ctx, drop); err != nil {
					t.Error(err)
				}
			}()
			pool, err := OpenRuntimeDatabase(ctx, config)
			if pool != nil {
				pool.Close()
			}
			if pool != nil || !errors.Is(err, errRecoveryBootProof) {
				t.Error("partial human authority enabled legacy serving", item.kind, item.name, err)
			}
		})
	}
}
