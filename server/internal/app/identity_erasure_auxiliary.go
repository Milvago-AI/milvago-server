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

//go:embed identity_erasure_auxiliary.sql
var identityErasureAuxiliarySQL string

func initializeIdentityErasureAuxiliary(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if err := requireIdentityErasureAPI(ctx, tx); err != nil {
		return err
	}
	return withConversationGlobalCatalog(ctx, tx, func() error {
		if err := initializeBoundedReadMigration(ctx, tx, identityErasureAuxiliarySQL); err != nil {
			return err
		}
		roles := []string{runtimeRole, projectorRole}
		if err := restrictConversationGlobalRelation(ctx, tx, "public.identity_erasure_auxiliary_progress", roles); err != nil {
			return err
		}
		if err := validateConversationGlobalRelation(ctx, tx, conversationGlobalRelation{
			name:    "identity_erasure_auxiliary_progress",
			columns: []string{"organization_id", "subject_id", "job_id", "filter_id", "cursor_set", "reports_complete", "filters_complete", "updated_at"},
			keys:    []string{"organization_id", "subject_id"}, checks: []string{`isfinite(updated_at)`},
			foreign: []conversationGlobalForeignKey{{"conversation_erasure_jobs", []string{"organization_id", "subject_id"}, []string{"organization_id", "subject_id"}}},
		}, roles); err != nil {
			return err
		}
		for _, role := range roles {
			if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.fence_erasing_saved_filter_subject() FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
				return err
			}
		}
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT p.proowner=current_user::regrole AND p.prosecdef AND p.provolatile='v' AND p.proparallel='u'
 AND p.prorettype='trigger'::regtype AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off'] AND cardinality(p.proconfig)=3
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
 FROM pg_proc p WHERE p.oid='public.fence_erasing_saved_filter_subject()'::regprocedure`).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errors.New("identity auxiliary fence has incompatible authority")
		}
		return requireIdentityAuxiliaryFence(ctx, tx)
	})
}

func requireIdentityAuxiliaryFence(ctx context.Context, tx pgx.Tx) error {
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_trigger
 WHERE tgrelid='public.shadow_saved_filters'::regclass AND tgname='identity_erasure_saved_filter_fence'
 AND tgfoid=to_regprocedure('public.fence_erasing_saved_filter_subject()') AND NOT tgisinternal
 AND tgenabled='O' AND tgtype=23 AND NOT tgdeferrable AND tgnargs=0 AND tgqual IS NULL
 AND cardinality(tgattr)=2 AND tgattr::smallint[] @> ARRAY[
 (SELECT attnum FROM pg_attribute WHERE attrelid='public.shadow_saved_filters'::regclass AND attname='filters'),
 (SELECT attnum FROM pg_attribute WHERE attrelid='public.shadow_saved_filters'::regclass AND attname='organization_id')]::smallint[])`).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("identity auxiliary saved-filter fence is unavailable")
	}
	return nil
}

type identityAuxiliaryErasurePass struct {
	Reports, Filters int64
	Examined         int
	Exhausted        bool
	Waiting          bool
}

func identityAuxiliaryErasureAvailable(ctx context.Context, tx pgx.Tx) (bool, error) {
	var progress, fence bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.identity_erasure_auxiliary_progress') IS NOT NULL,
 to_regprocedure('public.fence_erasing_saved_filter_subject()') IS NOT NULL`).Scan(&progress, &fence); err != nil {
		return false, err
	}
	if !progress && !fence {
		return false, nil
	}
	if !progress || !fence {
		return false, errors.New("identity auxiliary erasure migration is incomplete")
	}
	if err := requireIdentityAuxiliaryFence(ctx, tx); err != nil {
		return false, err
	}
	return true, nil
}

// Exhausted covers these auxiliary artifacts only. The pending job, subject
// digest and opaque receipts remain until independent completion authority.
// No source helper is permitted to accept this later phase as a shadow lease.
func processIdentityAuxiliaryErasureBatch(ctx context.Context, pool *pgxpool.Pool, org, subject string, maximum int) (pass identityAuxiliaryErasurePass, resultErr error) {
	if !readmodelUUIDPattern.MatchString(org) || !readmodelUUIDPattern.MatchString(subject) || maximum < 1 || maximum > 5000 {
		return pass, errors.New("invalid identity auxiliary erasure scope")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	defer func() {
		if resultErr != nil {
			pass = identityAuxiliaryErasurePass{}
			if conversationRetirementLockBusy(resultErr) {
				pass, resultErr = identityAuxiliaryErasurePass{Waiting: true}, nil
			}
		}
	}()
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return pass, err
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, strings.ToLower(org)); err != nil {
		return pass, err
	}
	chain, err := barrierChain(ctx, tx, org)
	if err != nil {
		return pass, err
	}
	if len(chain) == 0 || !strings.EqualFold(chain[len(chain)-1], org) {
		return pass, errors.New("identity auxiliary organization unavailable")
	}
	for i, id := range chain {
		query := `SELECT pg_advisory_xact_lock_shared(` + barrierKeySQL + `)`
		if i == len(chain)-1 {
			query = `SELECT pg_advisory_xact_lock(` + barrierKeySQL + `)`
		}
		if _, err = tx.Exec(ctx, query, id); err != nil {
			return pass, err
		}
	}
	if err = requireIdentityErasureAPI(ctx, tx); err != nil {
		return pass, err
	}
	// Hold the ordinary writer locks before checking dependencies and the
	// trigger. Concurrent DDL must not add a cascade after that catalog check.
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.aggregate_reports,public.shadow_saved_filters IN ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return pass, err
	}
	if err = requireIdentityAuxiliaryFence(ctx, tx); err != nil {
		return pass, err
	}
	var unknownReferences bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f'
 AND confrelid IN('public.aggregate_reports'::regclass,'public.shadow_saved_filters'::regclass))`).Scan(&unknownReferences); err != nil {
		return pass, err
	}
	if unknownReferences {
		return pass, errors.New("identity auxiliary erasure has unsupported dependent artifacts")
	}
	for _, query := range []string{`SELECT public.require_identity_binding_context($1)`, `SELECT 1 FROM public.readmodel_lock_parents($1)`} {
		if _, err = tx.Exec(ctx, query, org); err != nil {
			return pass, err
		}
	}
	var job string
	var revision int64
	err = tx.QueryRow(ctx, `SELECT job_id::text,revision FROM public.conversation_erasure_jobs
 WHERE organization_id=$1 AND subject_id=$2 AND phase='other_artifacts' AND lease_until<=clock_timestamp() FOR UPDATE NOWAIT`, org, subject).Scan(&job, &revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return identityAuxiliaryErasurePass{Waiting: true}, nil
	}
	if err != nil {
		return pass, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.identity_erasure_auxiliary_progress
 (organization_id,subject_id,job_id,filter_id,cursor_set,reports_complete,filters_complete,updated_at)
 VALUES($1,$2,$3,'00000000-0000-0000-0000-000000000000',false,false,false,clock_timestamp()) ON CONFLICT DO NOTHING`, org, subject, job); err != nil {
		return pass, err
	}
	var after string
	var cursor, reportsDone, filtersDone bool
	err = tx.QueryRow(ctx, `SELECT filter_id::text,cursor_set,reports_complete,filters_complete FROM public.identity_erasure_auxiliary_progress
 WHERE organization_id=$1 AND subject_id=$2 AND job_id=$3 FOR UPDATE NOWAIT`, org, subject, job).Scan(&after, &cursor, &reportsDone, &filtersDone)
	if err != nil {
		return pass, err
	}
	if reportsDone && filtersDone {
		return identityAuxiliaryErasurePass{Exhausted: true}, nil
	}
	if !reportsDone {
		// Reports intentionally contain no subject locator. Invalidate the tenant's
		// frozen aggregates rather than retain a cell influenced by erased facts.
		tag, err := tx.Exec(ctx, `WITH due AS MATERIALIZED (
 SELECT week_start FROM public.aggregate_reports WHERE organization_id=$1 ORDER BY week_start LIMIT $2 FOR UPDATE NOWAIT)
 DELETE FROM public.aggregate_reports r USING due WHERE r.organization_id=$1 AND r.week_start=due.week_start`, org, maximum)
		if err != nil {
			return pass, err
		}
		pass.Reports = tag.RowsAffected()
		if err = tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.aggregate_reports WHERE organization_id=$1)`, org).Scan(&reportsDone); err != nil {
			return pass, err
		}
	}
	remaining := maximum - int(pass.Reports)
	if reportsDone && !filtersDone && remaining > 0 {
		query := `SELECT id FROM public.shadow_saved_filters WHERE organization_id=$1 ORDER BY id LIMIT $2`
		args := []any{org, min(128, remaining)}
		if cursor {
			query = `SELECT id FROM public.shadow_saved_filters WHERE organization_id=$1 AND id>$3::uuid ORDER BY id LIMIT $2`
			args = append(args, after)
		}
		var keys []string
		if err = tx.QueryRow(ctx, `WITH page AS MATERIALIZED (`+query+`)
 SELECT coalesce(array_agg(id::text ORDER BY id),ARRAY[]::text[]) FROM page`, args...).Scan(&keys); err != nil {
			return pass, err
		}
		pass.Examined = len(keys)
		if len(keys) == 0 {
			filtersDone = true
		} else {
			// Seek before testing JSON; a long prefix of unrelated filters must not
			// turn one small erasure batch into a full tenant scan.
			tag, err := tx.Exec(ctx, `WITH page AS MATERIALIZED (
	SELECT id,filters FROM public.shadow_saved_filters WHERE organization_id=$1 AND id=ANY($2::uuid[])), matching AS MATERIALIZED (
	SELECT id FROM page WHERE EXISTS(SELECT 1 FROM jsonb_array_elements_text(CASE jsonb_typeof(filters->'actor_id')
 WHEN 'array' THEN filters->'actor_id' WHEN 'string' THEN jsonb_build_array(filters->'actor_id') ELSE '[]'::jsonb END) actor(value)
	WHERE lower(actor.value)=$3)), due AS MATERIALIZED (
	SELECT f.id FROM matching m JOIN public.shadow_saved_filters f ON f.organization_id=$1 AND f.id=m.id ORDER BY f.id FOR UPDATE OF f NOWAIT)
 DELETE FROM public.shadow_saved_filters f USING due WHERE f.organization_id=$1 AND f.id=due.id`, org, keys, strings.ToLower(subject))
			if err != nil {
				return pass, err
			}
			pass.Filters = tag.RowsAffected()
			after, cursor = keys[len(keys)-1], true
		}
	}
	if pass.Reports < 0 || pass.Filters < 0 || pass.Reports+pass.Filters > int64(maximum) {
		return pass, errors.New("identity auxiliary erasure exceeded its batch bound")
	}
	if _, err = tx.Exec(ctx, `UPDATE public.identity_erasure_auxiliary_progress
 SET filter_id=$4,cursor_set=$5,reports_complete=$6,filters_complete=$7,updated_at=clock_timestamp()
 WHERE organization_id=$1 AND subject_id=$2 AND job_id=$3`, org, subject, job, after, cursor, reportsDone, filtersDone); err != nil {
		return pass, err
	}
	var audit string
	if err = tx.QueryRow(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details)
 VALUES($1,'system','identity.erasure.auxiliary.artifacts',$2,jsonb_build_object('reports',$3::bigint,'filters',$4::bigint,'examined',$5::integer,'local_exhausted',$6::boolean)) RETURNING id`, org, job, pass.Reports, pass.Filters, pass.Examined, reportsDone && filtersDone).Scan(&audit); err != nil {
		return pass, err
	}
	if err = enqueuePrivacyAudit(ctx, tx, org, audit); err != nil {
		return pass, err
	}
	tag, err := tx.Exec(ctx, `UPDATE public.conversation_erasure_jobs
 SET reference_count=reference_count+$5,pass_count=pass_count+1,revision=revision+1,updated_at=clock_timestamp()
 WHERE organization_id=$1 AND subject_id=$2 AND job_id=$3 AND revision=$4 AND phase='other_artifacts' AND lease_until<=clock_timestamp()`, org, subject, job, revision, pass.Reports+pass.Filters)
	if err != nil {
		return pass, err
	}
	if tag.RowsAffected() != 1 {
		return pass, errConversationErasureLease
	}
	pass.Exhausted = reportsDone && filtersDone
	return pass, tx.Commit(ctx)
}
