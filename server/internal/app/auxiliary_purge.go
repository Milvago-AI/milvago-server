package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var auxiliaryPurgeFamilies = []string{"associations", "dlp_history", "dlp_snapshots", "discovery_entities", "discovery_coverage", "discovery_runs", "ai_governance_exceptions", "subjects", "reports", "candidates", "reveals", "sensitive_outbox", "consultation_dedupe", "enrollments", "installer_profiles", "api_keys"}

// Only this closed set may supply identifiers or predicates. Physical locators
// are held under row locks and consumed in the same statement and transaction.
func boundedAuxiliaryPurgeSQL(family string) (string, error) {
	var table, predicate string
	switch family {
	case "associations":
		table, predicate = "device_collaborators", "s.expires_at<$2"
	case "dlp_history":
		table, predicate = "dlp_device_policy_history", "s.delivered_at<$2-interval '90 days' AND NOT EXISTS(SELECT 1 FROM public.dlp_decisions d WHERE d.organization_id=s.organization_id AND d.policy_fingerprint=s.fingerprint)"
	case "dlp_snapshots":
		table, predicate = "dlp_policy_snapshots", "s.created_at<$2-interval '90 days' AND NOT EXISTS(SELECT 1 FROM public.dlp_decisions d WHERE d.organization_id=s.organization_id AND d.policy_fingerprint=s.fingerprint) AND NOT EXISTS(SELECT 1 FROM public.dlp_device_policy_history h WHERE h.organization_id=s.organization_id AND h.fingerprint=s.fingerprint) AND NOT EXISTS(SELECT 1 FROM public.dlp_settings d WHERE d.organization_id=s.organization_id AND d.policy=s.policy)"
	case "discovery_entities":
		table, predicate = "discovery_entities", "s.expires_at<$2 OR s.last_seen<$3"
	case "discovery_coverage":
		table, predicate = "discovery_coverage", "s.expires_at<$2 OR s.checked_at<$3"
	case "discovery_runs":
		table, predicate = "discovery_runs", "s.created_at<$3"
	case "ai_governance_exceptions":
		table, predicate = "ai_governance_exceptions", "s.approved_at<$3 AND (s.expires_at<$2 OR s.revoked_at IS NOT NULL OR s.policy_revision<>coalesce((SELECT revision FROM public.ai_governance_policies p WHERE p.organization_id=s.organization_id),0))"
	case "subjects":
		table, predicate = "collaborators", "s.last_associated_at<$4 AND NOT EXISTS(SELECT 1 FROM public.shadow_events e WHERE e.organization_id=s.organization_id AND e.collaborator_id=s.id) AND NOT EXISTS(SELECT 1 FROM public.device_collaborators d WHERE d.organization_id=s.organization_id AND d.collaborator_id=s.id) AND NOT public.discovery_subject_observations_pending(s.organization_id,s.id)"
	case "reports":
		table, predicate = "aggregate_reports", "s.expires_at<$2"
	case "candidates":
		table, predicate = "candidate_domains", "s.last_seen<$3 AND s.status='new'"
	case "reveals":
		table, predicate = "identity_reveals", "s.expires_at<$2"
	case "sensitive_outbox":
		table, predicate = "privacy_audit_outbox", "s.state IN ('held','failed') AND s.updated_at<$2-interval '30 days'"
	case "consultation_dedupe":
		table, predicate = "subject_views", "s.last_at<$2-interval '10 minutes'"
	case "enrollments":
		table, predicate = "enrollments", "s.expires_at<$2-interval '1 day'"
	case "installer_profiles":
		table, predicate = "installer_profiles", "s.revoked AND coalesce(s.revoked_at,s.created_at)<$2-interval '30 days'"
	case "api_keys":
		table, predicate = "api_keys", "coalesce(s.revoked_at,s.expires_at)<$2-interval '90 days'"
	default:
		return "", errors.New("invalid auxiliary purge family")
	}
	qualified := pgx.Identifier{"public", table}.Sanitize()
	return `WITH due AS MATERIALIZED (SELECT s.tableoid AS relation,s.ctid AS locator FROM ` + qualified + ` s
 WHERE s.organization_id=$1 AND $2::timestamptz IS NOT NULL AND $3::timestamptz IS NOT NULL AND $4::timestamptz IS NOT NULL
 AND (` + predicate + `) LIMIT 5000 FOR UPDATE OF s SKIP LOCKED)
 DELETE FROM ` + qualified + ` d USING due WHERE d.organization_id=$1 AND d.tableoid=due.relation AND d.ctid=due.locator`, nil
}

func (a *App) purgeAuxiliaryBatch(ctx context.Context, org, family string) (int64, error) {
	query, err := boundedAuxiliaryPurgeSQL(family)
	if err != nil {
		return 0, err
	}
	tx, err := tenantTx(ctx, a.db, org)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return 0, err
	}
	bindingsReady := false
	if family == "associations" || family == "subjects" {
		bindingsReady, err = identityBindingProtocolAvailable(ctx, tx)
		if err != nil {
			return 0, err
		}
	}
	exclusiveSubjects := family == "subjects" && bindingsReady
	if err = sharedBarrier(ctx, tx, org, !exclusiveSubjects); err != nil {
		return 0, err
	}
	if family == "subjects" {
		if exclusiveSubjects {
			if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(`+barrierKeySQL+`)`, org); err != nil {
				return 0, err
			}
		}
		if err = pinConversationGlobalSourceScope(ctx, tx, org); err != nil {
			return 0, err
		}
	}
	var now time.Time
	var days int
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp(),retention_days FROM public.settings WHERE organization_id=$1 FOR SHARE`, org).Scan(&now, &days); err != nil {
		return 0, err
	}
	privacy, err := a.readPrivacy(ctx, tx, org)
	if err != nil {
		return 0, err
	}
	var count int64
	if bindingsReady {
		if err = requireIdentityErasureAPI(ctx, tx); err != nil {
			return 0, err
		}
		statement := `SELECT public.purge_expired_identity_bindings($1,5000)`
		args := []any{org}
		if family == "subjects" {
			statement = `SELECT public.purge_unreferenced_identity_subjects($1,$2,5000)`
			args = append(args, privacy.Config.IdentityDays)
		}
		if err = tx.QueryRow(ctx, statement, args...).Scan(&count); err != nil {
			return 0, err
		}
	} else {
		tag, err := tx.Exec(ctx, query, org, now, now.UTC().AddDate(0, 0, -days), now.UTC().AddDate(0, 0, -privacy.Config.IdentityDays))
		if err != nil {
			return 0, err
		}
		count = tag.RowsAffected()
	}
	if count > 0 {
		if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details) VALUES($1,'system','retention.purge','organization',jsonb_build_object($2::text,$3::bigint))`, org, family, count); err != nil {
			return 0, err
		}
	}
	return count, tx.Commit(ctx)
}

func (a *App) purgeExpiredAuxiliaryBatches(ctx context.Context, org string) error {
	for _, family := range auxiliaryPurgeFamilies {
		for {
			count, err := a.purgeAuxiliaryBatch(ctx, org, family)
			if err != nil {
				return err
			}
			if count < factPurgeBatchSize {
				break
			}
		}
	}
	return nil
}

// buildAggregateReportBatch publishes at most one week. Each slice of the week is read in its
// own short transaction, so that a large fleet holds no lock for the whole reading. It returns 1
// when a week was due, even if it was no longer to publish at the end: others may follow.
func (a *App) buildAggregateReportBatch(ctx context.Context, org string) (int, error) {
	var week reportWeek
	due := func(tx pgx.Tx, now time.Time) error {
		weeks, err := a.dueReportWeeks(ctx, tx, org, now)
		week = reportWeek{}
		if len(weeks) > 0 {
			week = weeks[0]
		}
		return err
	}
	if err := a.reportTransaction(ctx, org, due); err != nil || week.start.IsZero() {
		return 0, err
	}
	first, uses, step := week.start, reportUses{}, time.Hour
	for from := week.start; from.Before(week.end); {
		err := a.reportTransaction(ctx, org, func(tx pgx.Tx, now time.Time) error {
			if _, err := a.dueReportWeeks(ctx, tx, org, now); err != nil {
				return err
			}
			return uses.read(ctx, tx, from, from.Add(step))
		})
		var refused *pgconn.PgError
		if errors.As(err, &refused) && refused.Code == "57014" && step > time.Minute && ctx.Err() == nil {
			step /= 2
			continue
		}
		if err != nil {
			return 0, err
		}
		from = from.Add(step)
	}
	return 1, a.reportTransaction(ctx, org, func(tx pgx.Tx, now time.Time) (err error) {
		// Settings may have changed since the first slice: publish under the current ones.
		if err = due(tx, now); err == nil && week.start.Equal(first) {
			_, err = week.publish(ctx, tx, org, uses)
		}
		return err
	})
}

func (a *App) reportTransaction(ctx context.Context, org string, work func(pgx.Tx, time.Time) error) error {
	tx, err := tenantTx(ctx, a.db, org)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return err
	}
	if err = sharedBarrier(ctx, tx, org, true); err != nil {
		return err
	}
	if err = pinConversationGlobalSourceScope(ctx, tx, org); err != nil {
		return err
	}
	var now time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp() FROM public.settings WHERE organization_id=$1 FOR SHARE`, org).Scan(&now); err != nil {
		return err
	}
	if err = work(tx, now); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (a *App) buildAggregateReportBatches(ctx context.Context, org string) error {
	for {
		count, err := a.buildAggregateReportBatch(ctx, org)
		if err != nil {
			return err
		}
		if count == 0 {
			return nil
		}
	}
}

func (a *App) cleanupAuthenticationBatch(ctx context.Context, table string) (int64, error) {
	switch table {
	case "sessions", "login_attempts", "setup_sessions", "trusted_login_devices", "mobile_sessions":
	default:
		return 0, errors.New("invalid authentication cleanup relation")
	}
	tx, err := beginDatabaseTx(ctx, a.db)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return 0, err
	}
	qualified := pgx.Identifier{"public", table}.Sanitize()
	tag, err := tx.Exec(ctx, `WITH due AS MATERIALIZED (SELECT tableoid AS relation,ctid AS locator FROM `+qualified+` WHERE expires_at<clock_timestamp() LIMIT 5000 FOR UPDATE SKIP LOCKED)
 DELETE FROM `+qualified+` d USING due WHERE d.tableoid=due.relation AND d.ctid=due.locator`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), tx.Commit(ctx)
}

func (a *App) cleanupExpiredAuthentication(ctx context.Context) error {
	for _, table := range []string{"sessions", "login_attempts", "setup_sessions", "trusted_login_devices", "mobile_sessions"} {
		for {
			count, err := a.cleanupAuthenticationBatch(ctx, table)
			if err != nil {
				return err
			}
			if count < factPurgeBatchSize {
				break
			}
		}
	}
	return nil
}
