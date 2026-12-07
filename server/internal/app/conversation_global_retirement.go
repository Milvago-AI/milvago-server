package app

import (
	"context"
	_ "embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed conversation_global_retirement.sql
var conversationGlobalRetirementSQL string

type conversationRetirementPass struct {
	Examined int
	Applied  int
	Prepared bool
	Waiting  bool
}

func initializeConversationGlobalRetirement(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	return withConversationGlobalCatalog(ctx, tx, func() error {
		if err := initializeConversationGlobalCoverage(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
		if err := initializeConversationGlobalRetirementStage(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
		var existed bool
		if err := tx.QueryRow(ctx, `SELECT to_regclass('public.readmodel_conversation_global_retirement') IS NOT NULL`).Scan(&existed); err != nil {
			return err
		}
		if err := initializeBoundedReadMigration(ctx, tx, conversationGlobalRetirementSQL); err != nil {
			return err
		}
		roles := []string{runtimeRole, projectorRole}
		if err := restrictConversationGlobalRelation(ctx, tx, `public.readmodel_conversation_global_retirement`, roles); err != nil {
			return err
		}
		spec := conversationGlobalRelation{
			name:    "readmodel_conversation_global_retirement",
			columns: []string{"organization_id", "generation", "stream", "cursor_set", "bucket_start", "device_id", "source", "tool", "provider", "initial_key"},
			keys:    []string{"organization_id"},
			checks: []string{`generation>0`, `stream BETWEEN 0 AND 2`, `isfinite(bucket_start) AND bucket_start=date_trunc('hour',bucket_start,'UTC')`,
				`NOT cursor_set OR (source='browser' AND provider IN ('chatgpt.com','chat.openai.com') AND (initial_key LIKE 'conv:%' OR initial_key LIKE 'corr:%' OR initial_key LIKE 'event:%'))`},
			foreign: []conversationGlobalForeignKey{{"organizations", []string{"organization_id"}, []string{"id"}}},
		}
		if err := validateConversationGlobalRelation(ctx, tx, spec, roles); err != nil {
			return err
		}
		if !existed {
			if err := initializeFactLeafVacuum(ctx, tx, `public.readmodel_conversation_global_retirement`, spec.name); err != nil {
				return err
			}
		}
		for _, table := range []string{"readmodel_conversation_starts", "readmodel_conversation_correlations"} {
			key, predicate := "initial_key", ""
			if table == "readmodel_conversation_correlations" {
				key = "correlation_id"
				predicate = `source='browser' AND provider IN ('chatgpt.com','chat.openai.com')`
			}
			index := conversationGlobalIndex{table + "_retirement", []string{"organization_id", "bucket_start", "device_id", "source", "tool", "provider", key}, nil, predicate}
			if err := validateConversationGlobalIndexContract(ctx, tx, table, index); err != nil {
				return err
			}
		}
		workDay := conversationGlobalIndex{"readmodel_work_conversation_day", []string{"organization_id", "bucket_start", "device_id"}, nil, `family='shadow' AND device_scoped AND (dirty_models&2)=2`}
		if err := validateConversationGlobalIndexContract(ctx, tx, "readmodel_work", workDay); err != nil {
			return err
		}
		for _, function := range []struct {
			signature, result string
			set               bool
		}{
			{"advance_conversation_global_retirement(uuid,uuid,integer)", "record", true},
			{"commit_conversation_global_retirement(uuid,uuid)", "void", false},
		} {
			for _, role := range roles {
				if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.`+function.signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
					return err
				}
			}
			var valid bool
			if err := tx.QueryRow(ctx, `SELECT (p.proowner=current_user::regrole AND NOT p.prosecdef AND p.proisstrict AND p.provolatile='v' AND p.proparallel='u'
 AND p.proretset=$4 AND p.prorettype=to_regtype($3) AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off'] AND cardinality(p.proconfig)=3
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) IS TRUE

 FROM pg_proc p WHERE p.oid=to_regprocedure($5)`, runtimeRole, projectorRole, function.result, function.set, "public."+function.signature).Scan(&valid); err != nil {
				return err
			}
			if !valid {
				return errors.New("global conversation retirement function has incompatible privileges")
			}
		}
		return nil
	})
}

// Epoch changes need a brief exclusive scope. Bulk preparation happens in a
// subsequent shared transaction, isolated from publication by device locks.
func prepareConversationGlobalRetirementEpoch(ctx context.Context, pool *pgxpool.Pool, org, lease string, day time.Time, maximum int) (_ conversationRetirementPass, resultErr error) {
	var pass conversationRetirementPass
	day = day.UTC()
	if !readmodelUUIDPattern.MatchString(org) || !readmodelUUIDPattern.MatchString(lease) || maximum < 1 || maximum > 64 || !day.Equal(day.Truncate(24*time.Hour)) {
		return pass, errors.New("invalid conversation retirement scope")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	request, err := beginReadmodelWork(ctx, pool, org)
	if err != nil {
		return pass, err
	}
	defer rollbackReadmodelWork(request)
	var expired bool
	if err = request.QueryRow(ctx, `SELECT $1::timestamptz+interval '24 hours'<=clock_timestamp()-1095*interval '24 hours'`, day).Scan(&expired); err != nil {
		return pass, err
	}
	if !expired {
		return pass, errors.New("conversation retirement exceeds the database admission horizon")
	}
	var held bool
	if err = request.QueryRow(ctx, `SELECT public.request_conversation_global_retirement($1,$2)`, org, lease).Scan(&held); err != nil {
		return pass, err
	}
	if err = request.Commit(ctx); err != nil {
		return pass, err
	}
	if !held {
		pass.Waiting = true
		return pass, nil
	}
	releaseOnExit := true
	defer func() {
		if releaseOnExit {
			resultErr = errors.Join(resultErr, releaseConversationGlobalRetirementIntent(pool, org, lease))
		}
	}()
	tx, err := beginReadmodelWork(ctx, pool, org)
	if err != nil {
		return pass, err
	}
	defer rollbackReadmodelWork(tx)
	if err = tx.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement($1)`, org).Scan(&held); err != nil {
		return pass, err
	}
	if !held {
		releaseOnExit = false
		pass.Waiting = true
		return pass, nil
	}
	var currentLease bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.conversation_global_retirement_intent WHERE organization_id=$1 AND lease_token=$2 AND lease_until>clock_timestamp() FOR UPDATE)`, org, lease).Scan(&currentLease); err != nil {
		return pass, err
	}
	if !currentLease {
		return pass, errors.New("conversation retirement lost its active lease")
	}
	var generation int64
	var phase string
	var retired *time.Time
	err = tx.QueryRow(ctx, `SELECT generation,phase,retiring_day FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1 FOR UPDATE`, org).Scan(&generation, &phase, &retired)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return pass, err
	}
	finish := func() (conversationRetirementPass, error) {
		if err := tx.QueryRow(ctx, `SELECT public.release_conversation_global_retirement($1,$2)`, org, lease).Scan(&held); err != nil {
			return pass, err
		}
		if !held {
			return pass, errors.New("conversation retirement lost its release token")
		}
		err := tx.Commit(ctx)
		if err == nil {
			releaseOnExit = false
		}
		return pass, err
	}
	if phase == "committed" {
		pass.Waiting = true
		return finish()
	}
	if phase == "" || phase == "idle" {
		var ready bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_conversation_global_coverage c
 JOIN public.readmodel_conversation_global_bootstrap h USING(organization_id) CROSS JOIN public.conversation_global_source_bounds($1) b
 WHERE c.organization_id=$1 AND c.enumeration='device_hours_v3' AND c.covered_from<=b.covered_from AND c.covered_to>=b.covered_to
 AND h.covered_from<=b.covered_from AND h.covered_to>=b.covered_to
 AND $2::timestamptz>=b.covered_from AND $2::timestamptz+interval '24 hours'<=b.covered_to)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND staged_generation IS NOT NULL)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_global WHERE organization_id=$1 AND staged_generation IS NOT NULL)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_global_stage WHERE organization_id=$1)`, org, day).Scan(&ready); err != nil {
			return pass, err
		}
		if !ready {
			pass.Waiting = true
			return finish()
		}
		// Overflow is rejected by PostgreSQL rather than wrapping a generation.
		if err = tx.QueryRow(ctx, `INSERT INTO public.readmodel_conversation_global_epoch AS e(organization_id,generation,phase,retiring_day)
 VALUES($1,1,'preparing',$2) ON CONFLICT(organization_id) DO UPDATE SET generation=e.generation+1,phase='preparing',retiring_day=excluded.retiring_day,updated_at=clock_timestamp()
 RETURNING generation`, org, day).Scan(&generation); err != nil {
			return pass, err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_retirement(organization_id,generation,stream,cursor_set,bucket_start,device_id,source,tool,provider,initial_key)
 VALUES($1,$2,0,false,$3,'00000000-0000-0000-0000-000000000000','','','','')
 ON CONFLICT(organization_id) DO UPDATE SET generation=excluded.generation,stream=0,cursor_set=false,bucket_start=excluded.bucket_start,device_id=excluded.device_id,source='',tool='',provider='',initial_key=''`, org, generation, day); err != nil {
			return pass, err
		}
	} else if phase != "preparing" || retired == nil || !retired.Equal(day) {
		return pass, errors.New("another conversation retirement day is in progress")
	}
	return finish()
}

// Use a new bounded transaction after the data transaction has rolled back.
// Token matching prevents an expired owner from clearing its successor's gate.
func releaseConversationGlobalRetirementIntent(pool *pgxpool.Pool, org, lease string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return releaseConversationGlobalRetirementIntentContext(ctx, pool, org, lease)
}

func releaseConversationGlobalRetirementIntentContext(ctx context.Context, pool *pgxpool.Pool, org, lease string) error {
	tx, err := tenantTx(ctx, pool, org)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SELECT public.release_conversation_global_retirement($1,$2)`, org, lease); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
