package app

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Authorized handlers already retain parent relation locks. They must never
// WAIT for a source root that DROP has fenced; NOWAIT lets the caller end the
// transaction before reporting its bounded retry response. A successful root
// pin permits preparing/folding to proceed and protects the subsequent source
// and epoch statement from concurrent physical removal.
func pinConversationGlobalSourceNowait(ctx context.Context, tx pgx.Tx, org string) error {
	if tx == nil || !readmodelUUIDPattern.MatchString(org) {
		return errors.New("invalid conversation source read scope")
	}
	var installed, valid bool
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.to_regclass('public.readmodel_conversation_global_epoch') IS NOT NULL,
 (pg_catalog.current_setting('transaction_isolation')='read committed'
 AND nullif(pg_catalog.current_setting('milvago.organization_id',true),'')::uuid=$1::uuid) IS TRUE`, org).Scan(&installed, &valid); err != nil {
		return err
	}
	if !installed {
		return nil
	}
	if !valid {
		return errors.New("conversation source reads require the current tenant and read-committed isolation")
	}
	_, err := tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE NOWAIT`)
	var failure *pgconn.PgError
	if errors.As(err, &failure) && failure.Code == "55P03" {
		return &pgconn.PgError{Code: "55P03", ConstraintName: "milvago_conversation_retirement", Message: "conversation source retirement is pending"}
	}
	return err
}

// The epoch and source overlay must be read in a command after this returns.
// A snapshot taken before waiting for partition DDL can otherwise combine an
// old epoch with a newly detached source tree. ONLY pins the root without
// opening every historical leaf. Retirement must take the exclusive root pin
// before touching dependent partitions, to avoid a root/leaf lock inversion.
// Call this before authorization queries or any other public relation access:
// a waiting reader must not retain an FK parent's relation lock needed by DROP.
// Current authorization follows the privacy pin in the same transaction.
// Finish this bounded transaction before writing a response.
func pinConversationGlobalSource(ctx context.Context, tx pgx.Tx, org string) error {
	if tx == nil || !readmodelUUIDPattern.MatchString(org) {
		return errors.New("invalid conversation source read scope")
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.current_setting('transaction_isolation')='read committed'
 AND nullif(pg_catalog.current_setting('milvago.organization_id',true),'')::uuid=$1::uuid
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_locks l JOIN pg_catalog.pg_class c ON c.oid=l.relation
 WHERE l.pid=pg_catalog.pg_backend_pid() AND l.locktype='relation' AND l.granted AND c.relnamespace='public'::regnamespace)`, org).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("conversation source reads require the current tenant and an unused read-committed transaction")
	}
	if err := boundStorageTransaction(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE`); err != nil {
		return err
	}
	return sharedBarrier(ctx, tx, org, true)
}

// Acquire before any DETACH, DROP, or final marker proof. A producer's root
// RowExclusiveLock must drain before the proof; later producers wait until
// the epoch and physical removal commit together. The enclosing maintainer
// owns privacy/parent pins and every affected organization's exclusive scope.
func lockConversationGlobalRetirementSource(ctx context.Context, tx pgx.Tx) error {
	if tx == nil {
		return errors.New("missing retirement transaction")
	}
	if err := boundStorageTransaction(ctx, tx); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS EXCLUSIVE MODE;
 LOCK TABLE ONLY public.shadow_content IN ACCESS EXCLUSIVE MODE`)
	return err
}
