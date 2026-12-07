package app

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Removing the out-of-band boot setting cannot turn an installed recovery
// authority back into an ordinary serving database. Treat partial installation,
// wrong relation kinds and unexpected function overloads as activated too.
func requireRecoveryAuthorityAbsent(ctx context.Context, db recoveryBootQueryer) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var absent bool
	if err := db.QueryRow(ctx, `SELECT NOT pg_catalog.pg_is_in_recovery()
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relname IN('recovery_human_authority_application','recovery_journal_boot_anchors','recovery_human_changes_state','recovery_human_membership_generations','recovery_human_authority_outcomes','recovery_human_authority_state','recovery_human_genesis_binding','recovery_human_replay_cache','recovery_journal_checkpoint','recovery_journal_human_genesis','recovery_journal_identity','recovery_journal_intents','recovery_journal_membership_profile','recovery_journal_profile_rejections','recovery_journal_records','recovery_membership_binding'))
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname='public' AND p.proname IN('recovery_worker_boot_proof','guard_recovery_human_application','finish_recovery_human_application','refuse_recovery_journal_boot_anchor_change','guard_recovery_human_changes_state','capture_recovery_journal_human_genesis','capture_recovery_journal_membership_profile','guard_recovery_human_authority_outcome','guard_recovery_human_authority_state','prepare_recovery_journal_intent','recovery_journal_boot_proof','recovery_journal_instance_matches','recovery_journal_intent_status','recovery_journal_membership_epoch','recovery_journal_retention_floor','refuse_recovery_human_genesis_binding_change','refuse_recovery_human_replay_cache_change','refuse_recovery_journal_rewrite','refuse_recovery_membership_binding_change','require_recovery_human_authority_write','require_recovery_intent_producer_context','require_recovery_journal_append','require_recovery_journal_intent_immutability','require_recovery_profile_rejection'))`).Scan(&absent); err != nil || !absent {
		return errRecoveryBootProof
	}
	return nil
}

func preflightRecoveryAuthorityAbsent(ctx context.Context, config *pgxpool.Config) error {
	if config == nil || config.ConnConfig == nil {
		return errRecoveryBootProof
	}
	connection, err := pgx.ConnectConfig(ctx, config.ConnConfig.Copy())
	if err != nil {
		return errRecoveryBootProof
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = connection.Close(closeCtx)
	}()
	return requireRecoveryAuthorityAbsent(ctx, connection)
}

// This hook is copied with the control configuration to the serving pools.
// Connection admission is also rechecked under a lock for every pool borrow.
// Non-serving jobs and old binaries still require separate fencing.
func attachRecoveryAuthorityAbsenceGuard(config *pgxpool.Config) {
	previous := config.AfterConnect
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if err := requireRecoveryAuthorityAbsent(ctx, conn); err != nil {
			return errRecoveryBootProof
		}
		if previous != nil {
			return previous(ctx, conn)
		}
		return nil
	}
	attachRecoveryAbsenceBorrowFence(config)
}
