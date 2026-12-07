package app

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
)

var errRecoveryJournalErasureStaged = errors.New("recovery erasure is staged and still requires verification")

func (target *recoveryJournalPostgresTarget) openSubjectErasureFact(record recoveryJournalRecord) (recoveryJournalFact, error) {
	if record.Envelope.Kind != "erase_subject" {
		return recoveryJournalFact{}, errRecoveryJournalEvidence
	}
	fact, err := openRecoveryJournalFact(target.erasureKeys[record.Envelope.KeyID], record.Envelope)
	if err != nil || record.Envelope.EventID != recoveryJournalSubjectErasureID(fact.Organization, fact.Target) {
		return recoveryJournalFact{}, errRecoveryJournalEvidence
	}
	return fact, nil
}

func lockRecoveryJournalErasurePrivacy(ctx context.Context, tx pgx.Tx, org string) error {
	chain, err := barrierChain(ctx, tx, org)
	if err != nil || len(chain) < 1 || len(chain) > 21 || chain[len(chain)-1] != org {
		return errRecoveryJournalEvidence
	}
	for i, id := range chain {
		query := `SELECT pg_try_advisory_xact_lock_shared(` + barrierKeySQL + `)`
		if i == len(chain)-1 {
			query = `SELECT pg_try_advisory_xact_lock(` + barrierKeySQL + `)`
		}
		var held bool
		if err := tx.QueryRow(ctx, query, id).Scan(&held); err != nil {
			return err
		}
		if !held {
			return errRecoveryJournalFactPending
		}
	}
	current, err := barrierChain(ctx, tx, org)
	if err != nil || !slices.Equal(chain, current) {
		return errRecoveryJournalEvidence
	}
	if _, err := tx.Exec(ctx, `SELECT public.require_identity_binding_context($1)`, org); err != nil {
		return err
	}
	return nil
}

// The caller holds the blocked checkpoint row for the verified next record.
// The hold, invalidation, and pending digest must share its transaction.
func stageRecoveryJournalSubjectErasure(ctx context.Context, tx pgx.Tx, fact recoveryJournalFact) error {
	if err := lockRecoveryJournalErasurePrivacy(ctx, tx, fact.Organization); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.conversation_erasure_jobs IN SHARE ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return err
	}
	if err := validateConversationGlobalRelation(ctx, tx, conversationErasureJobRelation(), nil); err != nil {
		return err
	}
	var exact bool
	if err := tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=c.oid AND NOT tgisinternal)
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
 AND (SELECT count(*)=1 FROM pg_constraint WHERE conrelid=c.oid AND contype='f')
 AND EXISTS(SELECT 1 FROM pg_policy p WHERE p.polrelid=c.oid AND p.polname='tenant' AND p.polcmd='*'
 AND p.polpermissive AND p.polroles=ARRAY[0::oid]
 AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)
 AND regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g')=$1)
 FROM pg_class c WHERE c.oid='public.conversation_erasure_jobs'::regclass`,
		`organization_id=NULLIFcurrent_setting'milvago.organization_id'::text,true,''::text::uuid`).Scan(&exact); err != nil || !exact {
		return errRecoveryJournalEvidence
	}
	if _, err := enqueueConversationErasureJob(ctx, tx, fact.Organization, fact.Target); err != nil {
		return err
	}
	return invalidateHistoricalJobsForRestriction(ctx, tx, fact.Organization)
}
