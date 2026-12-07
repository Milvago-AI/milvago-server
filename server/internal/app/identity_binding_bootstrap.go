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

//go:embed identity_binding_bootstrap.sql
var identityBindingBootstrapSQL string

func initializeIdentityBindingBootstrap(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	var fenced bool
	if err := tx.QueryRow(ctx, `SELECT NOT has_table_privilege($1,'public.device_collaborators','INSERT,UPDATE,DELETE')
 AND NOT has_any_column_privilege($1,'public.device_collaborators','INSERT,UPDATE')`, runtimeRole).Scan(&fenced); err != nil {
		return err
	}
	if !fenced {
		return errors.New("identity bootstrap retains legacy pointer writer authority")
	}
	if err := requireIdentityErasureAPI(ctx, tx); err != nil {
		return err
	}
	ready, err := identityReadFloorAvailable(ctx, tx)
	if err != nil {
		return err
	}
	if !ready {
		return errors.New("identity bootstrap requires durable retention floors")
	}
	if err = initializeBoundedReadMigration(ctx, tx, identityBindingBootstrapSQL); err != nil {
		return err
	}
	roles := []string{runtimeRole, projectorRole}
	if err = restrictConversationGlobalRelation(ctx, tx, "public.identity_binding_bootstrap", roles); err != nil {
		return err
	}
	if err = validateConversationGlobalRelation(ctx, tx, conversationGlobalRelation{
		name: "identity_binding_bootstrap", columns: []string{"organization_id", "device_id", "cursor_set", "complete", "identity_days", "started_at", "updated_at"}, keys: []string{"organization_id"},
		checks:  []string{`identity_days BETWEEN 7 AND 1095`, `isfinite(started_at)`, `isfinite(updated_at)`},
		foreign: []conversationGlobalForeignKey{{"organizations", []string{"organization_id"}, []string{"id"}}},
	}, roles); err != nil {
		return err
	}
	for _, name := range []string{"seed_identity_binding_bootstrap", "fence_identity_binding_bootstrap"} {
		for _, role := range roles {
			if _, err = tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.`+pgx.Identifier{name}.Sanitize()+`() FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
				return err
			}
		}
		var valid bool
		if err = tx.QueryRow(ctx, `SELECT p.proowner=current_user::regrole AND p.prosecdef AND NOT p.proisstrict AND NOT p.proretset
 AND p.prorettype='trigger'::regtype AND p.provolatile='v' AND p.proparallel='u' AND p.pronargs=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off'] AND cardinality(p.proconfig)=3
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
 FROM pg_proc p WHERE p.oid=to_regprocedure($1)`, "public."+name+"()").Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errors.New("identity bootstrap trigger has incompatible authority")
		}
	}
	var valid bool
	if err = tx.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.organizations'::regclass AND tgname='seed_identity_binding_bootstrap'
 AND tgfoid='public.seed_identity_binding_bootstrap()'::regprocedure AND NOT tgisinternal AND tgenabled='O' AND tgtype=5 AND tgnargs=0)
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.device_collaborators'::regclass AND tgname='identity_binding_bootstrap_fence'
 AND tgfoid='public.fence_identity_binding_bootstrap()'::regprocedure AND NOT tgisinternal AND tgenabled='O' AND tgtype=31 AND tgnargs=0)
 AND NOT EXISTS(SELECT 1 FROM pg_partition_tree('public.shadow_events'::regclass) t WHERE NOT EXISTS(
 SELECT 1 FROM pg_trigger g WHERE g.tgrelid=t.relid AND g.tgname='identity_binding_bootstrap_fence'
 AND g.tgfoid='public.fence_identity_binding_bootstrap()'::regprocedure AND NOT g.tgisinternal AND g.tgenabled='O' AND g.tgtype=31 AND g.tgnargs=0))`).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("identity bootstrap source write fence is incomplete")
	}
	return nil
}

type identityBindingBootstrapPass struct {
	Examined, Inserted, Erased, Detached int
	Complete, Waiting                    bool
}

// Migration retains real pointer intervals. It never infers an association
// from a fact, renews an eight-hour grant or overwrites an opaque receipt.
func bootstrapIdentityBindingBatch(ctx context.Context, pool *pgxpool.Pool, org string, maximum int) (pass identityBindingBootstrapPass, resultErr error) {
	if !readmodelUUIDPattern.MatchString(org) || maximum < 1 || maximum > 500 {
		return pass, errors.New("invalid identity bootstrap scope")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	defer func() {
		if resultErr != nil {
			pass = identityBindingBootstrapPass{}
			if conversationRetirementLockBusy(resultErr) {
				pass, resultErr = identityBindingBootstrapPass{Waiting: true}, nil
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
		return pass, errors.New("identity bootstrap organization unavailable")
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
	for _, query := range []string{`SELECT public.require_identity_binding_context($1)`, `SELECT 1 FROM public.readmodel_lock_parents($1)`} {
		if _, err = tx.Exec(ctx, query, org); err != nil {
			return pass, err
		}
	}
	policy, err := readReadmodelIdentityPolicy(ctx, tx, org)
	if err != nil {
		return pass, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.identity_binding_bootstrap VALUES($1,'00000000-0000-0000-0000-000000000000',false,false,$2,clock_timestamp(),clock_timestamp()) ON CONFLICT(organization_id) DO NOTHING`, org, policy.Days); err != nil {
		return pass, err
	}
	var after string
	var cursorSet bool
	var days int
	if err = tx.QueryRow(ctx, `SELECT device_id::text,cursor_set,complete,identity_days FROM public.identity_binding_bootstrap WHERE organization_id=$1 FOR UPDATE`, org).Scan(&after, &cursorSet, &pass.Complete, &days); err != nil {
		return pass, err
	}
	if pass.Complete {
		return pass, tx.Commit(ctx)
	}
	query := `SELECT device_id::text FROM public.device_collaborators WHERE organization_id=$1 ORDER BY device_id LIMIT $2`
	args := []any{org, maximum}
	if cursorSet {
		query = `SELECT device_id::text FROM public.device_collaborators WHERE organization_id=$1 AND device_id>$3::uuid ORDER BY device_id LIMIT $2`
		args = append(args, after)
	}
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return pass, err
	}
	devices, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return pass, err
	}
	if len(devices) > maximum {
		return pass, errors.New("identity bootstrap exceeded its device bound")
	}
	if len(devices) > 0 {
		// Fixed hash models reuse plans; the only enumeration was the bounded
		// pointer PK seek above. Lock devices in the same order as other writers.
		if _, err = tx.Exec(ctx, `SET LOCAL plan_cache_mode=auto; SET LOCAL jit=off`); err != nil {
			return pass, err
		}
		for _, table := range []string{"devices", "device_collaborators"} {
			key := "device_id"
			if table == "devices" {
				key = "id"
			}
			rows, err := tx.Query(ctx, `SELECT `+key+`::text FROM public.`+table+` WHERE organization_id=$1 AND `+key+`=ANY($2::uuid[]) ORDER BY `+key+` FOR UPDATE NOWAIT`, org, devices)
			if err != nil {
				return pass, err
			}
			locked, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return pass, err
			}
			if len(locked) != len(devices) {
				return pass, errors.New("identity bootstrap pointer scope changed")
			}
		}
		var invalid bool
		if err = tx.QueryRow(ctx, `WITH selected AS MATERIALIZED (
 SELECT * FROM public.device_collaborators WHERE organization_id=$1 AND device_id=ANY($2::uuid[]))
 SELECT EXISTS(SELECT 1 FROM selected WHERE NOT(isfinite(bound_at) AND isfinite(expires_at) AND bound_at<=clock_timestamp()
 AND expires_at>bound_at AND expires_at<=bound_at+interval '8 hours'))
 OR EXISTS(SELECT 1 FROM selected d JOIN public.identity_binding_windows w ON w.organization_id=d.organization_id AND w.device_id=d.device_id AND w.bound_at=d.bound_at
 WHERE w.until_at<>d.expires_at OR (w.subject_present AND w.subject_id<>d.collaborator_id) OR (w.erased AND w.until_at>clock_timestamp()))`, org, devices).Scan(&invalid); err != nil {
			return pass, err
		}
		if invalid {
			return pass, errors.New("legacy identity pointer conflicts with retained history or interval bounds")
		}
		if err = tx.QueryRow(ctx, `WITH selected AS MATERIALIZED (
 SELECT d.*,EXISTS(SELECT 1 FROM public.conversation_erasure_jobs j WHERE j.organization_id=d.organization_id AND j.subject_id=d.collaborator_id) erased
 FROM public.device_collaborators d WHERE d.organization_id=$1 AND d.device_id=ANY($2::uuid[])
 AND NOT EXISTS(SELECT 1 FROM public.identity_binding_windows w WHERE w.organization_id=d.organization_id AND w.device_id=d.device_id AND w.bound_at=d.bound_at)),
 bounds AS MATERIALIZED (SELECT s.*,CASE WHEN erased THEN least(expires_at,clock_timestamp()) ELSE expires_at END until_at FROM selected s),
 chosen AS MATERIALIZED (SELECT b.*,NOT erased AND expires_at>public.identity_retained_after($1) AND until_at+$3::integer*interval '24 hours'>clock_timestamp() named FROM bounds b),
 inserted AS (
 INSERT INTO public.identity_binding_windows(organization_id,device_id,bound_at,until_at,binding_period,subject_id,subject_present,erased,identity_until,expires_at)
 SELECT organization_id,device_id,bound_at,until_at,tstzrange(bound_at,until_at,'[)'),
 CASE WHEN named THEN collaborator_id ELSE '00000000-0000-0000-0000-000000000000'::uuid END,named,erased,
 until_at+$3::integer*interval '24 hours',until_at+1096*interval '24 hours' FROM chosen RETURNING erased)
 SELECT count(*),count(*) FILTER(WHERE erased) FROM inserted`, org, devices, days).Scan(&pass.Inserted, &pass.Erased); err != nil {
			return pass, err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM public.device_collaborators d USING public.identity_binding_windows w
 WHERE d.organization_id=$1 AND d.device_id=ANY($2::uuid[]) AND w.organization_id=d.organization_id AND w.device_id=d.device_id AND w.bound_at=d.bound_at AND w.erased`, org, devices)
		if err != nil {
			return pass, err
		}
		pass.Detached = int(tag.RowsAffected())
		pass.Examined = len(devices)
	}
	pass.Complete = len(devices) == 0
	if len(devices) > 0 {
		after = devices[len(devices)-1]
		cursorSet = true
	}
	if _, err = tx.Exec(ctx, `UPDATE public.identity_binding_bootstrap SET device_id=$2,cursor_set=$3,complete=$4,updated_at=clock_timestamp() WHERE organization_id=$1`, org, after, cursorSet, pass.Complete); err != nil {
		return pass, err
	}
	var audit string
	if err = tx.QueryRow(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details)
 VALUES($1::uuid,'system','identity.binding.bootstrap',$1::uuid::text,jsonb_build_object('examined',$2::integer,'inserted',$3::integer,'erased',$4::integer,'complete',$5::boolean,'detached',$6::integer)) RETURNING id`, org, pass.Examined, pass.Inserted, pass.Erased, pass.Complete, pass.Detached).Scan(&audit); err != nil {
		return pass, err
	}
	if err = enqueuePrivacyAudit(ctx, tx, org, audit); err != nil {
		return pass, err
	}
	return pass, tx.Commit(ctx)
}
