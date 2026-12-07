package app

import (
	"context"
	_ "embed"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed conversation_erasure_jobs.sql
var conversationErasureJobsSQL string

var errConversationErasureLease = errors.New("conversation erasure lease is no longer current")

// This private storage is not a completion authority. Its last phase still
// requires all other artifacts and the independent recovery journal protocol.
type conversationErasureJob struct {
	Organization, Subject, ID, Lease, Phase string
	Revision                                int64
}

func conversationErasureJobRelation() conversationGlobalRelation {
	return conversationGlobalRelation{
		name:    "conversation_erasure_jobs",
		columns: []string{"organization_id", "subject_id", "job_id", "phase", "lease_id", "lease_until", "revision", "fact_count", "reference_count", "pass_count", "created_at", "updated_at"},
		keys:    []string{"organization_id", "subject_id"},
		checks:  []string{`phase IN ('shadow','other_artifacts','awaiting_authority')`, `isfinite(lease_until)`, `revision>0`, `fact_count>=0`, `reference_count>=0`, `pass_count>=0`, `isfinite(created_at)`, `isfinite(updated_at)`},
		foreign: []conversationGlobalForeignKey{{"organizations", []string{"organization_id"}, []string{"id"}}},
	}
}

func initializeConversationErasureJobs(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	return withConversationGlobalCatalog(ctx, tx, func() error {
		if err := initializeBoundedReadMigration(ctx, tx, conversationErasureJobsSQL); err != nil {
			return err
		}
		roles := []string{runtimeRole, projectorRole}
		if err := restrictConversationGlobalRelation(ctx, tx, "public.conversation_erasure_jobs", roles); err != nil {
			return err
		}
		if err := validateConversationGlobalRelation(ctx, tx, conversationErasureJobRelation(), roles); err != nil {
			return err
		}
		if err := restrictConversationGlobalRelation(ctx, tx, "public.identity_erasure_repair_fences", roles); err != nil {
			return err
		}
		if err := validateConversationGlobalRelation(ctx, tx, conversationGlobalRelation{
			name: "identity_erasure_repair_fences", columns: []string{"organization_id", "subject_id", "job_id", "repair_before"}, keys: []string{"organization_id", "subject_id"},
			checks: []string{`isfinite(repair_before)`}, foreign: []conversationGlobalForeignKey{{"conversation_erasure_jobs", []string{"organization_id", "subject_id"}, []string{"organization_id", "subject_id"}}},
		}, roles); err != nil {
			return err
		}
		// Large source indexes are prepared concurrently before this transaction.
		if err := validateConversationGlobalIndexContract(ctx, tx, "shadow_events", conversationGlobalIndex{conversationErasureSourceIndex, []string{"organization_id", "collaborator_id", "device_id", "occurred_at", "id"}, nil, `collaborator_id IS NOT NULL`}); err != nil {
			return err
		}
		if err := validateConversationGlobalIndexContract(ctx, tx, "readmodel_work", conversationGlobalIndex{identityErasureWorkIndex, []string{"organization_id", "queued_at", "device_id", "bucket_start"}, nil, `family='shadow' AND device_scoped AND dirty_models<>0`}); err != nil {
			return err
		}
		const signature = "public.require_identity_not_erasing(uuid,text)"
		for _, role := range roles {
			if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION `+signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION `+signature+` TO `+pgx.Identifier{runtimeRole}.Sanitize()); err != nil {
			return err
		}
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT (p.proowner=current_user::regrole AND p.prosecdef AND p.proisstrict AND p.provolatile='s' AND p.proparallel='u'
 AND p.prorettype='void'::regtype AND NOT p.proretset AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off'] AND cardinality(p.proconfig)=3
 AND has_function_privilege($1,p.oid,'EXECUTE') AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner
 AND NOT(a.grantee=$1::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))) IS TRUE
 FROM pg_proc p WHERE p.oid='public.require_identity_not_erasing(uuid,text)'::regprocedure`, runtimeRole, projectorRole).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errors.New("identity erasure hold has incompatible function privileges")
		}
		return nil
	})
}

// The authenticated API must freeze identity bindings in its privacy-exclusive
// transaction before using this primitive. No public SQL grant is installed.
func enqueueConversationErasureJob(ctx context.Context, tx pgx.Tx, org, subject string) (string, error) {
	if !readmodelUUIDPattern.MatchString(org) || !readmodelUUIDPattern.MatchString(subject) {
		return "", errors.New("invalid conversation erasure job scope")
	}
	var guarded bool
	if err := tx.QueryRow(ctx, `SELECT nullif(current_setting('milvago.organization_id',true),'')::uuid=$1::uuid AND EXISTS(
 WITH key AS(SELECT hashtextextended('milvago-barrier:'||$1::uuid::text,0) id)
 SELECT 1 FROM pg_catalog.pg_locks l,key k WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='advisory' AND l.mode='ExclusiveLock'
 AND l.objsubid=1 AND l.classid=((k.id>>32)&4294967295)::oid AND l.objid=(k.id&4294967295)::oid
 AND l.database=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database()))`, org).Scan(&guarded); err != nil {
		return "", err
	}
	if !guarded {
		return "", errors.New("conversation erasure enqueue requires its organization privacy guard")
	}
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO public.conversation_erasure_jobs
 (organization_id,subject_id,job_id,phase,lease_id,lease_until,revision,fact_count,reference_count,pass_count,created_at,updated_at)
 VALUES($1,$2,pg_catalog.gen_random_uuid(),'shadow','00000000-0000-0000-0000-000000000000','1970-01-01 UTC',1,0,0,0,clock_timestamp(),clock_timestamp())
 ON CONFLICT(organization_id,subject_id) DO UPDATE SET subject_id=excluded.subject_id
 RETURNING job_id::text`, org, subject).Scan(&id)
	return id, err
}

func claimConversationErasureJob(ctx context.Context, pool *pgxpool.Pool, org, subject string) (job conversationErasureJob, claimed bool, resultErr error) {
	if !readmodelUUIDPattern.MatchString(org) || !readmodelUUIDPattern.MatchString(subject) {
		return job, false, errors.New("invalid conversation erasure job scope")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := beginReadmodelWork(ctx, pool, org)
	if err != nil {
		return job, false, err
	}
	defer rollbackReadmodelWork(tx)
	job.Organization, job.Subject = strings.ToLower(org), strings.ToLower(subject)
	// Never reuse a caller-supplied token, including when the previous worker died.
	err = tx.QueryRow(ctx, `UPDATE public.conversation_erasure_jobs SET lease_id=pg_catalog.gen_random_uuid(),lease_until=clock_timestamp()+interval '30 seconds',revision=revision+1,updated_at=clock_timestamp()
 WHERE organization_id=$1 AND subject_id=$2 AND phase='shadow' AND lease_until<=clock_timestamp()
 RETURNING job_id::text,lease_id::text,revision,phase`, org, subject).Scan(&job.ID, &job.Lease, &job.Revision, &job.Phase)
	if errors.Is(err, pgx.ErrNoRows) {
		return conversationErasureJob{}, false, nil
	}
	if err != nil {
		return conversationErasureJob{}, false, err
	}
	if err = tx.Commit(ctx); err != nil {
		return conversationErasureJob{}, false, err
	}
	return job, true, nil
}

func validConversationErasureJob(job conversationErasureJob) bool {
	return readmodelUUIDPattern.MatchString(job.Organization) && readmodelUUIDPattern.MatchString(job.Subject) && readmodelUUIDPattern.MatchString(job.ID) && readmodelUUIDPattern.MatchString(job.Lease) && job.Lease != "00000000-0000-0000-0000-000000000000" && job.Revision > 0 && job.Phase == "shadow"
}

func releaseConversationErasureJob(ctx context.Context, pool *pgxpool.Pool, job conversationErasureJob) error {
	if !validConversationErasureJob(job) {
		return errConversationErasureLease
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := beginReadmodelWork(ctx, pool, job.Organization)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	tag, err := tx.Exec(ctx, `UPDATE public.conversation_erasure_jobs SET lease_until='1970-01-01 UTC',revision=revision+1,updated_at=clock_timestamp()
 WHERE organization_id=$1 AND subject_id=$2 AND job_id=$3 AND lease_id=$4 AND revision=$5 AND phase='shadow'`, job.Organization, job.Subject, job.ID, job.Lease, job.Revision)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errConversationErasureLease
	}
	return tx.Commit(ctx)
}

func eraseConversationJobDayBatch(ctx context.Context, pool *pgxpool.Pool, job conversationErasureJob, device string, day time.Time, maximum int) (conversationErasurePass, conversationErasureJob, error) {
	return eraseConversationJobSelectedDayBatch(ctx, pool, job, device, day, maximum, false)
}

func eraseConversationJobNextDeviceDayBatch(ctx context.Context, pool *pgxpool.Pool, job conversationErasureJob, day time.Time, maximum int) (conversationErasurePass, conversationErasureJob, error) {
	return eraseConversationJobSelectedDayBatch(ctx, pool, job, "", day, maximum, true)
}

func eraseConversationJobSelectedDayBatch(ctx context.Context, pool *pgxpool.Pool, job conversationErasureJob, device string, day time.Time, maximum int, selectDevice bool) (conversationErasurePass, conversationErasureJob, error) {
	return eraseConversationJobSelectedDayModels(ctx, pool, job, device, day, maximum, selectDevice, false)
}

func repairConversationJobDeviceDayBatch(ctx context.Context, pool *pgxpool.Pool, job conversationErasureJob, device string, day time.Time, maximum int) (conversationErasurePass, conversationErasureJob, error) {
	return eraseConversationJobSelectedDayModels(ctx, pool, job, device, day, maximum, false, true)
}

func eraseConversationJobSelectedDayModels(ctx context.Context, pool *pgxpool.Pool, job conversationErasureJob, device string, day time.Time, maximum int, selectDevice, repairAllModels bool) (conversationErasurePass, conversationErasureJob, error) {
	if !validConversationErasureJob(job) {
		return conversationErasurePass{}, job, errConversationErasureLease
	}
	next := job
	erase := eraseConversationGlobalSubjectDaySelection
	if repairAllModels {
		erase = repairConversationGlobalSubjectDaySelection
	}
	pass, err := erase(ctx, pool, job.Organization, job.Subject, device, day, maximum, selectDevice, func(ctx context.Context, tx pgx.Tx, pass conversationErasurePass) error {
		err := tx.QueryRow(ctx, `UPDATE public.conversation_erasure_jobs SET fact_count=fact_count+$6,reference_count=reference_count+$7,pass_count=pass_count+1,
 revision=revision+1,lease_until=clock_timestamp()+interval '30 seconds',updated_at=clock_timestamp()
 WHERE organization_id=$1 AND subject_id=$2 AND job_id=$3 AND lease_id=$4 AND revision=$5 AND phase='shadow' AND lease_until>clock_timestamp()
 RETURNING revision`, job.Organization, job.Subject, job.ID, job.Lease, job.Revision, pass.Facts, pass.References).Scan(&next.Revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return errConversationErasureLease
		}
		return err
	})
	if err != nil {
		return conversationErasurePass{}, job, err
	}
	return pass, next, nil
}

// Select an actual remaining fact, including retained grace days. The validated
// native calendar bounds at most 4096 days; no identity-wide DISTINCT or count
// is needed. Selection holds no job row while acquiring privacy/source pins.
func selectConversationErasureJobDay(ctx context.Context, pool *pgxpool.Pool, job conversationErasureJob) (time.Time, bool, error) {
	if !validConversationErasureJob(job) {
		return time.Time{}, false, errConversationErasureLease
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := beginReadmodelWork(ctx, pool, job.Organization)
	if err != nil {
		return time.Time{}, false, err
	}
	defer rollbackReadmodelWork(tx)
	if err = pinConversationGlobalProjectorSourceScope(ctx, tx, job.Organization); err != nil {
		return time.Time{}, false, err
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE NOWAIT; SET LOCAL plan_cache_mode=force_custom_plan`); err != nil {
		return time.Time{}, false, err
	}
	var current bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2 AND job_id=$3 AND lease_id=$4 AND revision=$5 AND phase='shadow' AND lease_until>clock_timestamp())`, job.Organization, job.Subject, job.ID, job.Lease, job.Revision).Scan(&current); err != nil {
		return time.Time{}, false, err
	}
	if !current {
		return time.Time{}, false, errConversationErasureLease
	}
	var from, until, at time.Time
	if err = tx.QueryRow(ctx, `SELECT covered_from,covered_to FROM public.conversation_global_source_bounds($1)`, job.Organization).Scan(&from, &until); err != nil {
		return time.Time{}, false, err
	}
	err = tx.QueryRow(ctx, conversationErasureDaySQL, job.Organization, job.Subject, from, until).Scan(&at)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return at.UTC().Truncate(24 * time.Hour), true, nil
}

// This only drains shadow facts. Source exhaustion never means that identity
// artifacts or the independent recovery authority have acknowledged erasure.
func processConversationErasureJobBatch(ctx context.Context, pool *pgxpool.Pool, org, subject string, maximum int) (pass conversationErasurePass, resultErr error) {
	if maximum < 1 || maximum > 5000 {
		return pass, errors.New("invalid conversation erasure job batch bound")
	}
	job, claimed, err := claimConversationErasureJob(ctx, pool, org, subject)
	if err != nil {
		return pass, err
	}
	if !claimed {
		return conversationErasurePass{Waiting: true}, nil
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := releaseConversationErasureJob(cleanup, pool, job); err != nil && !errors.Is(err, errConversationErasureLease) {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	inspection, err := beginReadmodelWork(ctx, pool, org)
	if err != nil {
		return pass, err
	}
	bindingsReady, err := identityBindingProtocolAvailable(ctx, inspection)
	rollbackReadmodelWork(inspection)
	if err != nil {
		return pass, err
	}
	if bindingsReady {
		bindings, next, err := eraseIdentityBindingJobBatch(ctx, pool, job, maximum)
		if err != nil {
			return pass, err
		}
		job = next
		if !bindings.Exhausted {
			return conversationErasurePass{Waiting: bindings.Waiting}, nil
		}
	}
	day, present, err := selectConversationErasureJobDay(ctx, pool, job)
	if err != nil {
		return pass, err
	}
	if !present {
		if bindingsReady {
			device, repairDay, pending, err := selectIdentityErasureRepairDay(ctx, pool, job)
			if err != nil {
				return pass, err
			}
			if pending {
				pass, next, err := repairConversationJobDeviceDayBatch(ctx, pool, job, device, repairDay, maximum)
				job = next
				// This pass repaired one day; only a later empty selection may
				// observe exhaustion of the tenant's outstanding invalidations.
				pass.SourceExhausted = false
				return pass, err
			}
		}
		return conversationErasurePass{SourceExhausted: true}, nil
	}
	pass, next, err := eraseConversationJobNextDeviceDayBatch(ctx, pool, job, day, maximum)
	if err != nil {
		return conversationErasurePass{}, err
	}
	job = next
	// Here SourceExhausted applies to this selected day, not to the identity.
	return pass, nil
}
