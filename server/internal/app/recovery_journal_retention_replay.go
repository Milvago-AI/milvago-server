package app

import (
	"context"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// Called inside the authenticated target's locked boot/cursor transaction. This
// restores the irreversible floor and invalidates restored historical artifacts;
// current policy/identity reconciliation and expired source cleanup remain separate
// readiness obligations.
func applyRecoveryJournalRetentionFloor(ctx context.Context, tx pgx.Tx, record recoveryJournalRecord, fact recoveryJournalFact) error {
	if tx == nil || record.Envelope.Kind != "retention_floor" || !fact.valid(record.Envelope.Kind) {
		return errRecoveryJournalFactPending
	}
	if err := recoveryJournalApplicationOwner(ctx, tx); err != nil {
		return err
	}
	var scoped bool
	if err := tx.QueryRow(ctx, `SELECT nullif(current_setting('milvago.organization_id',true),'')=$1
 AND EXISTS(SELECT 1 FROM public.recovery_journal_checkpoint WHERE singleton AND instance=$2 AND blocked)`, fact.Organization, record.Envelope.Instance).Scan(&scoped); err != nil || !scoped {
		return errRecoveryJournalEvidence
	}
	return applyRecoveryJournalRetentionRows(ctx, tx, fact)
}

// Both entry points establish owner, tenant and their boot/live cursor fence.
func applyRecoveryJournalRetentionRows(ctx context.Context, tx pgx.Tx, fact recoveryJournalFact) error {
	if tx == nil || !fact.valid("retention_floor") {
		return errRecoveryJournalFactPending
	}
	var scoped bool
	chain, err := barrierChain(ctx, tx, fact.Organization)
	if err != nil {
		return err
	}
	if len(chain) < 1 || len(chain) > 21 || chain[len(chain)-1] != fact.Organization {
		return errRecoveryJournalEvidence
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.organizations WHERE id=$1 AND parent_id IS NULL)`, chain[0]).Scan(&scoped); err != nil || !scoped {
		return errRecoveryJournalEvidence
	}
	for i, id := range chain {
		query := `SELECT pg_advisory_xact_lock_shared(` + barrierKeySQL + `)`
		if i == len(chain)-1 {
			query = `SELECT pg_advisory_xact_lock(` + barrierKeySQL + `)`
		}
		if _, err := tx.Exec(ctx, query, id); err != nil {
			return err
		}
	}
	currentChain, err := barrierChain(ctx, tx, fact.Organization)
	if err != nil {
		return err
	}
	if !slices.Equal(chain, currentChain) {
		return errRecoveryJournalEvidence
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.organizations WHERE id=$1 AND parent_id IS NULL)`, chain[0]).Scan(&scoped); err != nil || !scoped {
		return errRecoveryJournalEvidence
	}
	spec := conversationGlobalRelation{name: "conversation_read_floors", columns: []string{"organization_id", "retained_after"}, keys: []string{"organization_id"}, checks: []string{`isfinite(retained_after)`}, foreign: []conversationGlobalForeignKey{{"organizations", []string{"organization_id"}, []string{"id"}}}}
	if fact.TargetType == "identity" {
		spec.name = "identity_read_floors"
		spec.columns = append(spec.columns, "updated_at")
		spec.checks = append(spec.checks, `isfinite(updated_at)`, `retained_after<=updated_at`)
		if err := validateIdentityFloorReadmodelFoundation(ctx, tx); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY `+pgx.Identifier{"public", spec.name}.Sanitize()+` IN ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return err
	}
	if err := validateConversationGlobalRelation(ctx, tx, spec, nil); err != nil {
		return err
	}
	// An added cascade, trigger or rewrite could expand a one-row restoration
	// into unbounded work or redirect it. Fence DDL before inspecting that catalog.
	var clean bool
	if err := tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f' AND confrelid=to_regclass($1))
 AND NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=to_regclass($1) AND NOT tgisinternal)
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class=to_regclass($1))
 AND EXISTS(SELECT 1 FROM pg_policy p WHERE p.polrelid=to_regclass($1) AND p.polname='tenant' AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
 AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)
 AND regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g')=$2)`, "public."+spec.name, `organization_id=NULLIFcurrent_setting'milvago.organization_id'::text,true,''::text::uuid`).Scan(&clean); err != nil || !clean {
		return errRecoveryJournalEvidence
	}
	floor := time.UnixMicro(fact.FloorMicros).UTC()
	if err := tx.QueryRow(ctx, `SELECT $1::timestamptz<=clock_timestamp()`, floor).Scan(&clean); err != nil || !clean {
		return errRecoveryJournalEvidence
	}
	if err := tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM `+pgx.Identifier{"public", spec.name}.Sanitize()+` WHERE organization_id=$1 AND (NOT isfinite(retained_after) OR retained_after>clock_timestamp()))`, fact.Organization).Scan(&clean); err != nil || !clean {
		return errRecoveryJournalEvidence
	}
	if fact.TargetType == "business" {
		_, err = tx.Exec(ctx, `INSERT INTO public.conversation_read_floors(organization_id,retained_after) VALUES($1,$2)
 ON CONFLICT(organization_id) DO UPDATE SET retained_after=excluded.retained_after WHERE conversation_read_floors.retained_after<excluded.retained_after`, fact.Organization, floor)
	} else {
		_, err = tx.Exec(ctx, `INSERT INTO public.identity_read_floors(organization_id,retained_after,updated_at) VALUES($1,$2,clock_timestamp())
 ON CONFLICT(organization_id) DO UPDATE SET retained_after=excluded.retained_after,updated_at=greatest(identity_read_floors.updated_at,excluded.updated_at)
 WHERE identity_read_floors.retained_after<excluded.retained_after`, fact.Organization, floor)
	}
	if err != nil {
		return err
	}
	return invalidateHistoricalJobsForRestriction(ctx, tx, fact.Organization)
}
