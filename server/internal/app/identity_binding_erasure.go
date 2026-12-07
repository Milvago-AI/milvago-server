package app

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type identityBindingErasurePass struct {
	Windows      int64
	Observations int64
	Detached     bool
	Exhausted    bool
	Waiting      bool
}

// One device and at most maximum windows are changed under the durable job's
// lease. Opaque intervals outlive the subject; exhaustion is not job completion.
func eraseIdentityBindingJobBatch(ctx context.Context, pool *pgxpool.Pool, job conversationErasureJob, maximum int) (pass identityBindingErasurePass, next conversationErasureJob, resultErr error) {
	next = job
	if !validConversationErasureJob(job) || maximum < 1 || maximum > 5000 {
		return pass, next, errors.New("invalid identity binding erasure batch")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	defer func() {
		if resultErr != nil {
			pass, next = identityBindingErasurePass{}, job
			if conversationRetirementLockBusy(resultErr) {
				pass, resultErr = identityBindingErasurePass{Waiting: true}, nil
			}
		}
	}()
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return pass, next, err
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, strings.ToLower(job.Organization)); err != nil {
		return pass, next, err
	}
	chain, err := barrierChain(ctx, tx, job.Organization)
	if err != nil {
		return pass, next, err
	}
	if len(chain) == 0 || !strings.EqualFold(chain[len(chain)-1], job.Organization) {
		return pass, next, errors.New("identity binding erasure organization unavailable")
	}
	for i, id := range chain {
		query := `SELECT pg_advisory_xact_lock_shared(` + barrierKeySQL + `)`
		if i == len(chain)-1 {
			query = `SELECT pg_advisory_xact_lock(` + barrierKeySQL + `)`
		}
		if _, err = tx.Exec(ctx, query, id); err != nil {
			return pass, next, err
		}
	}
	if _, err = tx.Exec(ctx, `SELECT public.require_identity_binding_context($1);`, job.Organization); err != nil {
		return pass, next, err
	}
	if _, err = tx.Exec(ctx, `SELECT 1 FROM public.readmodel_lock_parents($1)`, job.Organization); err != nil {
		return pass, next, err
	}
	if err = tx.QueryRow(ctx, `SELECT public.erase_discovery_subject_observations($1,$2,$3)`, job.Organization, job.Subject, maximum).Scan(&pass.Observations); err != nil {
		return pass, next, err
	}
	if pass.Observations > 0 {
		if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details)
 VALUES($1,'system','identity.erasure.discovery',$2,jsonb_build_object('observations',$3::bigint))`, job.Organization, job.Subject, pass.Observations); err != nil {
			return pass, next, err
		}
	} else {
		var device string
		err = tx.QueryRow(ctx, `SELECT device_id::text FROM public.identity_binding_windows
 WHERE organization_id=$1 AND subject_id=$2 AND subject_present AND NOT erased LIMIT 1`, job.Organization, job.Subject).Scan(&device)
		if errors.Is(err, pgx.ErrNoRows) {
			pass.Exhausted = true
		} else if err != nil {
			return pass, next, err
		} else {
			var locked string
			if err = tx.QueryRow(ctx, `SELECT id::text FROM public.devices WHERE organization_id=$1 AND id=$2 FOR UPDATE NOWAIT`, job.Organization, device).Scan(&locked); err != nil {
				return pass, next, err
			}
			var current bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.device_collaborators WHERE organization_id=$1 AND device_id=$2 AND collaborator_id=$3)`, job.Organization, device, job.Subject).Scan(&current); err != nil {
				return pass, next, err
			}
			if current {
				if err = tx.QueryRow(ctx, `SELECT public.close_identity_binding($1,$2)`, job.Organization, device).Scan(&pass.Detached); err != nil {
					return pass, next, err
				}
			}
			tag, err := tx.Exec(ctx, `WITH due AS MATERIALIZED (
 SELECT bound_at FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2 AND subject_id=$3 AND subject_present AND NOT erased
 ORDER BY bound_at LIMIT $4 FOR UPDATE NOWAIT)
 UPDATE public.identity_binding_windows w SET subject_id='00000000-0000-0000-0000-000000000000',subject_present=false,erased=true
 FROM due WHERE w.organization_id=$1 AND w.device_id=$2 AND w.bound_at=due.bound_at`, job.Organization, device, job.Subject, maximum)
			if err != nil {
				return pass, next, err
			}
			pass.Windows = tag.RowsAffected()
			if pass.Windows > 0 || pass.Detached {
				if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details)
 VALUES($1,'system','identity.erasure.bindings',$2,jsonb_build_object('windows',$3::bigint,'detached',$4::boolean))`, job.Organization, job.Subject, pass.Windows, pass.Detached); err != nil {
					return pass, next, err
				}
			}
		}
	}
	if err = tx.QueryRow(ctx, `UPDATE public.conversation_erasure_jobs SET revision=revision+1,pass_count=pass_count+1,
 lease_until=clock_timestamp()+interval '30 seconds',updated_at=clock_timestamp()
 WHERE organization_id=$1 AND subject_id=$2 AND job_id=$3 AND lease_id=$4 AND revision=$5 AND phase='shadow' AND lease_until>clock_timestamp()
 RETURNING revision`, job.Organization, job.Subject, job.ID, job.Lease, job.Revision).Scan(&next.Revision); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			err = errConversationErasureLease
		}
		return pass, next, err
	}
	if err = tx.Commit(ctx); err != nil {
		return pass, next, err
	}
	return pass, next, nil
}
