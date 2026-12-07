package app

import (
	"context"
	_ "embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed identity_maintenance_scan.sql
var identityMaintenanceScanSQL string

func initializeIdentityMaintenanceScan(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if err := requireIdentityErasureAPI(ctx, tx); err != nil {
		return err
	}
	var bootstrap bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.identity_binding_bootstrap') IS NOT NULL`).Scan(&bootstrap); err != nil {
		return err
	}
	if !bootstrap {
		return errors.New("identity maintenance requires its binding bootstrap")
	}
	return withConversationGlobalCatalog(ctx, tx, func() error {
		if err := initializeBoundedReadMigration(ctx, tx, identityMaintenanceScanSQL); err != nil {
			return err
		}
		roles := []string{runtimeRole, projectorRole}
		if err := restrictConversationGlobalRelation(ctx, tx, "public.identity_maintenance_scan", roles); err != nil {
			return err
		}
		return validateConversationGlobalRelation(ctx, tx, conversationGlobalRelation{
			name: "identity_maintenance_scan", columns: []string{"organization_id", "subject_id", "cursor_set", "updated_at"}, keys: []string{"organization_id"},
			checks: []string{`isfinite(updated_at)`}, foreign: []conversationGlobalForeignKey{{"organizations", []string{"organization_id"}, []string{"id"}}},
		}, roles)
	})
}

type identityMaintenanceScanPass struct {
	Subject          string
	Phase            string
	Examined         int
	Wrapped, Waiting bool
}

// This cursor records bounded scheduling, never erasure completion. No scan
// lock survives return; the selected job must still obtain a current lease.
func scanIdentityErasureJobs(ctx context.Context, pool *pgxpool.Pool, org string, maximum int) (pass identityMaintenanceScanPass, resultErr error) {
	if !readmodelUUIDPattern.MatchString(org) || maximum < 1 || maximum > 128 {
		return pass, errors.New("invalid identity maintenance scan scope")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	defer func() {
		if resultErr != nil {
			pass = identityMaintenanceScanPass{}
			if conversationRetirementLockBusy(resultErr) {
				pass, resultErr = identityMaintenanceScanPass{Waiting: true}, nil
			}
		}
	}()
	tx, err := beginReadmodelWork(ctx, pool, org)
	if err != nil {
		return pass, err
	}
	defer rollbackReadmodelWork(tx)
	if err = requireIdentityErasureAPI(ctx, tx); err != nil {
		return pass, err
	}
	auxiliary, err := identityAuxiliaryErasureAvailable(ctx, tx)
	if err != nil {
		return pass, err
	}
	var complete bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.identity_binding_bootstrap WHERE organization_id=$1 AND complete)`, org).Scan(&complete); err != nil {
		return pass, err
	}
	if !complete {
		return identityMaintenanceScanPass{Waiting: true}, nil
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.identity_maintenance_scan VALUES($1,'00000000-0000-0000-0000-000000000000',false,clock_timestamp()) ON CONFLICT(organization_id) DO NOTHING`, org); err != nil {
		return pass, err
	}
	var after string
	var cursor bool
	if err = tx.QueryRow(ctx, `SELECT subject_id::text,cursor_set FROM public.identity_maintenance_scan WHERE organization_id=$1 FOR UPDATE NOWAIT`, org).Scan(&after, &cursor); err != nil {
		return pass, err
	}
	query := `SELECT subject_id,job_id,phase,lease_until FROM public.conversation_erasure_jobs WHERE organization_id=$1 ORDER BY subject_id LIMIT $2`
	args := []any{org, maximum}
	if cursor {
		query = `SELECT subject_id,job_id,phase,lease_until FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id>$3::uuid ORDER BY subject_id LIMIT $2`
		args = append(args, after)
	}
	var candidate, last *string
	eligible := `p.phase='shadow'`
	if auxiliary {
		eligible = `(p.phase='shadow' OR (p.phase='other_artifacts' AND NOT EXISTS(
 SELECT 1 FROM public.identity_erasure_auxiliary_progress a WHERE a.organization_id=$1 AND a.subject_id=p.subject_id
 AND a.job_id=p.job_id AND a.reports_complete AND a.filters_complete)))`
	}
	if err = tx.QueryRow(ctx, `WITH page AS MATERIALIZED (`+query+`), chosen AS (
 SELECT subject_id,phase FROM page p WHERE `+eligible+` AND lease_until<=statement_timestamp() ORDER BY subject_id LIMIT 1)
 SELECT (SELECT count(*) FROM page),(SELECT subject_id::text FROM chosen),(SELECT subject_id::text FROM page ORDER BY subject_id DESC LIMIT 1),
 coalesce((SELECT phase FROM chosen),'')`, args...).Scan(&pass.Examined, &candidate, &last, &pass.Phase); err != nil {
		return pass, err
	}
	if candidate != nil {
		pass.Subject = *candidate
		after, cursor = *candidate, true
	} else if last != nil {
		after, cursor = *last, true
	} else {
		after, cursor = "00000000-0000-0000-0000-000000000000", false
		pass.Wrapped = true
	}
	if _, err = tx.Exec(ctx, `UPDATE public.identity_maintenance_scan SET subject_id=$2,cursor_set=$3,updated_at=clock_timestamp() WHERE organization_id=$1`, org, after, cursor); err != nil {
		return pass, err
	}
	return pass, tx.Commit(ctx)
}
