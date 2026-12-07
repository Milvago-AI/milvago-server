package app

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func conversationRetirementLockBusy(err error) bool {
	var failure *pgconn.PgError
	return errors.As(err, &failure) && failure.Code == "55P03"
}

// DETACH/DROP also takes AX on incoming-FK roots and on the referenced device
// and organization tables. Queue the credential-table fence FIRST, retaining
// no privacy, publisher or source locks while existing requests drain. Every
// later relation acquisition is NOWAIT: a request born before this fence may
// retain a parent in the opposite order and must be allowed to finish.
// A false result leaves an aborted transaction; the caller must roll it back.
func lockConversationGlobalRetirementNamespace(ctx context.Context, tx pgx.Tx) (bool, error) {
	var fresh bool
	if err := tx.QueryRow(ctx, `SELECT current_setting('transaction_isolation')='read committed'
 AND NOT EXISTS(SELECT 1 FROM pg_locks l JOIN pg_class c ON c.oid=l.relation
 WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='relation' AND c.relnamespace='public'::regnamespace)`).Scan(&fresh); err != nil {
		return false, err
	}
	if !fresh {
		return false, errors.New("conversation DDL requires an unused read-committed transaction")
	}
	_, err := tx.Exec(ctx, `LOCK TABLE ONLY public.devices IN ACCESS EXCLUSIVE MODE;
 LOCK TABLE ONLY public.organizations IN ACCESS EXCLUSIVE MODE NOWAIT;
 LOCK TABLE ONLY public.dlp_event_links IN ACCESS EXCLUSIVE MODE NOWAIT;
 LOCK TABLE ONLY public.shadow_events IN ACCESS EXCLUSIVE MODE NOWAIT;
 LOCK TABLE ONLY public.shadow_content IN ACCESS EXCLUSIVE MODE NOWAIT`)
	if conversationRetirementLockBusy(err) {
		return false, nil
	}
	return err == nil, err
}

// Namespace pins precede these advisory pins. Never wait for a raw coordinator
// holder that could itself be waiting for one of the fenced parent relations.
func tryConversationGlobalRetirementPrivacy(ctx context.Context, tx pgx.Tx, org string) (bool, error) {
	chain, err := barrierChain(ctx, tx, org)
	if err != nil {
		return false, err
	}
	for _, id := range chain {
		var held bool
		if err = tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock_shared(`+barrierKeySQL+`)`, id).Scan(&held); err != nil {
			return false, err
		}
		if !held {
			return false, nil
		}
	}
	return true, nil
}
