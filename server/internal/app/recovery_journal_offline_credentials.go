package app

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Only finishRecovery calls this, in the blocked restore owner's transaction
// after verifying the exact signed head and current identity. Do not run it
// during ordinary service. Old serving processes must already be fenced.
func invalidateRestoredHumanCredentials(ctx context.Context, tx pgx.Tx) error {
	if tx == nil {
		return errRecoveryJournalEvidence
	}
	const tables = `ONLY public.sessions,ONLY public.trusted_login_devices,ONLY public.login_attempts,
 ONLY public.setup_sessions,ONLY public.identity_reveals,ONLY public.mobile_sessions`
	if _, err := tx.Exec(ctx, `LOCK TABLE `+tables+` IN ACCESS EXCLUSIVE MODE NOWAIT`); err != nil {
		return err
	}
	var safe bool
	err := tx.QueryRow(ctx, `WITH roots AS(SELECT c.* FROM pg_class c WHERE c.relnamespace='public'::regnamespace
 AND c.relname IN('sessions','trusted_login_devices','login_attempts','setup_sessions','identity_reveals','mobile_sessions'))
 SELECT count(*)=6 AND bool_and(c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
 AND NOT EXISTS(SELECT 1 FROM pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=c.oid AND (NOT t.tgisinternal OR (t.tgtype&32)=32))
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite w WHERE w.ev_class=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_constraint k WHERE k.contype='f' AND k.confrelid=c.oid
 AND NOT(c.relname='sessions' AND k.conrelid=to_regclass('public.identity_reveals'))
 AND NOT(c.relname='mobile_sessions' AND k.conrelid=to_regclass('public.sessions')))) FROM roots c`).Scan(&safe)
	if err != nil || !safe {
		return errRecoveryJournalEvidence
	}
	// The built-in RESTRICT check is authoritative even for a dependency we
	// did not expect. Explicitly name identity_reveals so session removal does
	// not run an unbounded row cascade. TRUNCATE affects every tenant under
	// FORCE RLS, which is intentional only for these ephemeral credentials.
	_, err = tx.Exec(ctx, `TRUNCATE TABLE `+tables+` CONTINUE IDENTITY RESTRICT`)
	return err
}
