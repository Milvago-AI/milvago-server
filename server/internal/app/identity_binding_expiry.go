package app

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const identityBindingExpiryKeysSQL = `WITH frozen AS MATERIALIZED (
 SELECT device_id,bound_at,identity_until AS due_at FROM public.identity_binding_windows
 WHERE organization_id=$1 AND subject_present AND identity_until<=$2
 ORDER BY identity_until,device_id,bound_at LIMIT $3), logical AS MATERIALIZED (
 SELECT device_id,bound_at,until_at AS due_at FROM public.identity_binding_windows
 WHERE organization_id=$1 AND subject_present AND until_at<=$4::timestamptz
 ORDER BY until_at,device_id,bound_at LIMIT $3), candidates AS MATERIALIZED (
 SELECT device_id,bound_at,min(due_at) AS due_at FROM (
 SELECT * FROM frozen UNION ALL SELECT * FROM logical) k GROUP BY device_id,bound_at
 ORDER BY min(due_at),device_id,bound_at LIMIT $3)
 SELECT coalesce(jsonb_agg(jsonb_build_object('device_id',device_id,'at',bound_at) ORDER BY due_at,device_id,bound_at),'[]') FROM candidates`

// This owner-only pass anonymizes expired binding metadata, not receipts.
// A pending erasure must become an opaque erased interval before losing its UUID.
// It changes at most 5000 windows on at most 500 ordered, available devices.
func expireIdentityBindingMetadataBatch(ctx context.Context, pool *pgxpool.Pool, org string, maximum int) (pass identityBindingErasurePass, resultErr error) {
	if !readmodelUUIDPattern.MatchString(org) || maximum < 1 || maximum > 5000 {
		return pass, errors.New("invalid identity binding expiry scope")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	defer func() {
		if resultErr != nil {
			pass = identityBindingErasurePass{}
			if conversationRetirementLockBusy(resultErr) {
				pass, resultErr = identityBindingErasurePass{Waiting: true}, nil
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
		return pass, errors.New("identity binding expiry organization unavailable")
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
	if _, err = tx.Exec(ctx, `SELECT public.require_identity_binding_context($1)`, org); err != nil {
		return pass, err
	}
	if _, err = tx.Exec(ctx, `SELECT 1 FROM public.readmodel_lock_parents($1)`, org); err != nil {
		return pass, err
	}
	var cutoff time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&cutoff); err != nil {
		return pass, err
	}
	var floor *time.Time
	floorReady, err := identityReadFloorAvailable(ctx, tx)
	if err != nil {
		return pass, err
	}
	if floorReady {
		var current time.Time
		if err = tx.QueryRow(ctx, `SELECT public.identity_retained_after($1)`, org).Scan(&current); err != nil {
			return pass, err
		}
		floor = &current
	}
	var keys []byte
	if err = tx.QueryRow(ctx, identityBindingExpiryKeysSQL, org, cutoff, maximum, floor).Scan(&keys); err != nil {
		return pass, err
	}
	if len(keys) > 1024*1024 {
		return pass, errors.New("identity binding expiry keys exceeded their byte bound")
	}
	if string(keys) == "[]" {
		pass.Exhausted = true
		return pass, tx.Commit(ctx)
	}
	var devices []string
	if err = tx.QueryRow(ctx, `WITH selected AS MATERIALIZED (
 SELECT DISTINCT device_id FROM jsonb_to_recordset($2::jsonb) k(device_id uuid,at timestamptz) ORDER BY device_id LIMIT 500),
 locked AS MATERIALIZED (
 SELECT d.id FROM selected s JOIN public.devices d ON d.organization_id=$1 AND d.id=s.device_id ORDER BY d.id FOR UPDATE OF d SKIP LOCKED)
 SELECT coalesce(array_agg(id::text ORDER BY id),ARRAY[]::text[]) FROM locked`, org, keys).Scan(&devices); err != nil {
		return pass, err
	}
	if len(devices) == 0 {
		return identityBindingErasurePass{Waiting: true}, nil
	}
	if len(devices) > 500 {
		return pass, errors.New("identity binding expiry device scope exceeded its bound")
	}
	tag, err := tx.Exec(ctx, `WITH due AS MATERIALIZED (
 SELECT w.device_id,w.bound_at FROM jsonb_to_recordset($2::jsonb) k(device_id uuid,at timestamptz)
 JOIN public.identity_binding_windows w ON w.organization_id=$1 AND w.device_id=k.device_id AND w.bound_at=k.at
 WHERE w.device_id=ANY($3::uuid[]) AND w.subject_present AND (w.identity_until<=$4 OR w.until_at<=$5::timestamptz)
 ORDER BY w.device_id,w.bound_at FOR UPDATE OF w SKIP LOCKED)
 UPDATE public.identity_binding_windows w SET erased=w.erased OR EXISTS(SELECT 1 FROM public.conversation_erasure_jobs j
 WHERE j.organization_id=w.organization_id AND j.subject_id=w.subject_id),
 subject_id='00000000-0000-0000-0000-000000000000',subject_present=false
 FROM due WHERE w.organization_id=$1 AND w.device_id=due.device_id AND w.bound_at=due.bound_at`, org, keys, devices, cutoff, floor)
	if err != nil {
		return pass, err
	}
	pass.Windows = tag.RowsAffected()
	tag, err = tx.Exec(ctx, `DELETE FROM public.device_collaborators WHERE organization_id=$1 AND device_id=ANY($2::uuid[]) AND expires_at<=$3`, org, devices, cutoff)
	if err != nil {
		return pass, err
	}
	pass.Detached = tag.RowsAffected() > 0
	if pass.Windows > 0 || pass.Detached {
		if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details)
 VALUES($1,'system','retention.purge','organization',jsonb_build_object('binding_identity_windows',$2::bigint,'expired_current_binding',$3::boolean,'expired_current_bindings',$4::bigint,'binding_devices',$5::integer))`, org, pass.Windows, pass.Detached, tag.RowsAffected(), len(devices)); err != nil {
			return pass, err
		}
	}
	if pass.Windows == 0 && !pass.Detached {
		return identityBindingErasurePass{Waiting: true}, nil
	}
	return pass, tx.Commit(ctx)
}
