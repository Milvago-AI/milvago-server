package app

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type conversationErasurePass struct {
	Facts           int64
	References      int64
	SourceExhausted bool
	Waiting         bool
}

const conversationErasureDeviceSQL = `SELECT device_id::text FROM public.shadow_events WHERE organization_id=$1 AND collaborator_id=$2
 AND occurred_at>=$3 AND occurred_at<$4 LIMIT 1`
const conversationErasureDaySQL = `SELECT occurred_at FROM public.shadow_events WHERE organization_id=$1 AND collaborator_id=$2 AND occurred_at>=$3 AND occurred_at<$4 LIMIT 1`
const conversationErasureKeysSQL = `SELECT coalesce(jsonb_agg(jsonb_build_object('id',e.id,'at',e.occurred_at)),'[]') FROM (
 SELECT id,occurred_at FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND collaborator_id=$3
 AND occurred_at>=$4 AND occurred_at<$5 ORDER BY occurred_at,id LIMIT $6) e`

// This owner-worker primitive finishes only one device/day, never an identity.
// Retirement must finish first: no staged old view may retain erased metadata.
func eraseConversationGlobalSubjectDayBatch(ctx context.Context, pool *pgxpool.Pool, org, subject, device string, day time.Time, maximum int) (conversationErasurePass, error) {
	return eraseConversationGlobalSubjectDayBatchWithCheckpoint(ctx, pool, org, subject, device, day, maximum, nil)
}

// A durable job checkpoint must contain only local SQL. It commits with this
// batch's facts, models and audit; external journal delivery happens separately.
func eraseConversationGlobalSubjectDayBatchWithCheckpoint(ctx context.Context, pool *pgxpool.Pool, org, subject, device string, day time.Time, maximum int, checkpoint func(context.Context, pgx.Tx, conversationErasurePass) error) (pass conversationErasurePass, resultErr error) {
	return eraseConversationGlobalSubjectDaySelection(ctx, pool, org, subject, device, day, maximum, false, checkpoint)
}

// Automatic selection visits one indexed device in a UTC day. It never builds
// a DISTINCT device list or sorts all of an identity's retained facts.
func eraseConversationGlobalSubjectDaySelection(ctx context.Context, pool *pgxpool.Pool, org, subject, device string, day time.Time, maximum int, selectDevice bool, checkpoint func(context.Context, pgx.Tx, conversationErasurePass) error) (pass conversationErasurePass, resultErr error) {
	return eraseConversationGlobalSubjectDayModels(ctx, pool, org, subject, device, day, maximum, selectDevice, false, checkpoint)
}

func repairConversationGlobalSubjectDaySelection(ctx context.Context, pool *pgxpool.Pool, org, subject, device string, day time.Time, maximum int, selectDevice bool, checkpoint func(context.Context, pgx.Tx, conversationErasurePass) error) (conversationErasurePass, error) {
	return eraseConversationGlobalSubjectDayModels(ctx, pool, org, subject, device, day, maximum, selectDevice, true, checkpoint)
}

func eraseConversationGlobalSubjectDayModels(ctx context.Context, pool *pgxpool.Pool, org, subject, device string, day time.Time, maximum int, selectDevice, repairAllModels bool, checkpoint func(context.Context, pgx.Tx, conversationErasurePass) error) (pass conversationErasurePass, resultErr error) {
	day = day.UTC()
	if !readmodelUUIDPattern.MatchString(org) || !readmodelUUIDPattern.MatchString(subject) || (!selectDevice && !readmodelUUIDPattern.MatchString(device)) || (selectDevice && device != "") || maximum < 1 || maximum > 5000 || !day.Equal(day.Truncate(24*time.Hour)) || day.Year() < 1 || day.Year() > 9998 {
		return pass, errors.New("invalid conversation erasure scope")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	defer func() {
		if conversationRetirementLockBusy(resultErr) {
			pass, resultErr = conversationErasurePass{Waiting: true}, nil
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
	if _, err = tx.Exec(ctx, `SET LOCAL plan_cache_mode=force_custom_plan`); err != nil {
		return pass, err
	}
	chain, err := barrierChain(ctx, tx, org)
	if err != nil {
		return pass, err
	}
	if len(chain) == 0 || !strings.EqualFold(chain[len(chain)-1], org) {
		return pass, errors.New("conversation erasure organization is unavailable")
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
	var pinned int
	if err = tx.QueryRow(ctx, `SELECT 1 FROM public.readmodel_lock_parents($1)`, org).Scan(&pinned); err != nil {
		return pass, err
	}
	if err = pinConversationGlobalProjectorSourceScope(ctx, tx, org); err != nil {
		return pass, err
	}
	var idle bool
	if err = tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1 AND phase<>'idle')`, org).Scan(&idle); err != nil {
		return pass, err
	}
	if !idle {
		return conversationErasurePass{Waiting: true}, nil
	}
	end := day.Add(24 * time.Hour)
	if selectDevice {
		if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ROW EXCLUSIVE MODE NOWAIT`); err != nil {
			return pass, err
		}
		err = tx.QueryRow(ctx, conversationErasureDeviceSQL, org, subject, day, end).Scan(&device)
		if errors.Is(err, pgx.ErrNoRows) {
			pass.SourceExhausted = true
			if checkpoint != nil {
				if err = checkpoint(ctx, tx, pass); err != nil {
					return conversationErasurePass{}, err
				}
			}
			if err = tx.Commit(ctx); err != nil {
				return conversationErasurePass{}, err
			}
			return pass, nil
		}
		if err != nil {
			return pass, err
		}
	}
	for _, query := range []string{
		`SELECT count(*) FROM public.readmodel_lock_devices($1,ARRAY[$2::uuid],true)`,
		`SELECT count(*) FROM public.try_conversation_global_devices($1,ARRAY[$2::uuid],1)`,
	} {
		if err = tx.QueryRow(ctx, query, org, device).Scan(&pinned); err != nil {
			return pass, err
		}
		if pinned != 1 {
			return conversationErasurePass{Waiting: true}, nil
		}
	}
	var staged bool
	if err = tx.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND device_id=$2 AND staged_generation IS NOT NULL)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_global WHERE organization_id=$1 AND device_id=$2 AND staged_generation IS NOT NULL)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1 AND device_id=$2)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_global_stage WHERE organization_id=$1 AND device_id=$2)`, org, device).Scan(&staged); err != nil {
		return pass, err
	}
	if staged {
		return pass, &pgconn.PgError{Code: "55000", Message: "conversation erasure requires fully collected retirement views"}
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return pass, err
	}
	var keys []byte
	if err = tx.QueryRow(ctx, conversationErasureKeysSQL, org, device, subject, day, end, maximum).Scan(&keys); err != nil {
		return pass, err
	}
	if len(keys) > 1024*1024 {
		return pass, errors.New("conversation erasure keys exceeded their byte bound")
	}
	tag, err := tx.Exec(ctx, `WITH due AS MATERIALIZED (
 SELECT d.organization_id,d.device_id,d.event_id,d.event_occurred_at,d.id,d.occurred_at
 FROM jsonb_to_recordset($3::jsonb) k(id uuid,at timestamptz)
 JOIN public.dlp_event_links d ON d.organization_id=$1 AND d.device_id=$2
 AND d.event_id=k.id AND d.event_occurred_at=k.at
 LIMIT 5000 FOR UPDATE OF d SKIP LOCKED)
 DELETE FROM public.dlp_event_links d USING due
 WHERE (d.organization_id,d.device_id,d.event_id,d.event_occurred_at,d.id,d.occurred_at)=
 (due.organization_id,due.device_id,due.event_id,due.event_occurred_at,due.id,due.occurred_at)`, org, device, keys)
	if err != nil {
		return pass, err
	}
	pass.References = tag.RowsAffected()
	if pass.References > 0 {
		if err = auditConversationErasureBatch(ctx, tx, org, subject, 0, pass.References); err != nil {
			return conversationErasurePass{}, err
		}
		if checkpoint != nil {
			if err = checkpoint(ctx, tx, pass); err != nil {
				return conversationErasurePass{}, err
			}
		}
		if err = tx.Commit(ctx); err != nil {
			return conversationErasurePass{}, err
		}
		return pass, nil
	}
	var references bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM jsonb_to_recordset($3::jsonb) k(id uuid,at timestamptz)
 JOIN public.dlp_event_links d ON d.organization_id=$1 AND d.device_id=$2 AND d.event_id=k.id AND d.event_occurred_at=k.at)`, org, device, keys).Scan(&references); err != nil {
		return pass, err
	}
	if references {
		return conversationErasurePass{Waiting: true}, nil
	}
	var hours []time.Time
	if err = tx.QueryRow(ctx, `WITH erased AS (
 DELETE FROM public.shadow_events e USING jsonb_to_recordset($4::jsonb) k(id uuid,at timestamptz)
 WHERE e.organization_id=$1 AND e.device_id=$2 AND e.collaborator_id=$3 AND e.id=k.id AND e.occurred_at=k.at
 AND e.occurred_at>=$5 AND e.occurred_at<$6
 RETURNING e.organization_id,e.device_id,e.id,e.occurred_at,e.provider,e.user_key
 ), markers AS (
 INSERT INTO public.shadow_erased_events(organization_id,device_id,event_id,expires_at)
 SELECT organization_id,device_id,id,occurred_at+interval '1096 days' FROM erased
 ON CONFLICT(organization_id,device_id,event_id) DO UPDATE SET expires_at=greatest(shadow_erased_events.expires_at,excluded.expires_at) RETURNING event_id
 ), hour_keys AS MATERIALIZED (
 SELECT DISTINCT organization_id,device_id,date_trunc('hour',occurred_at,'UTC') bucket_start,provider,user_key FROM erased WHERE user_key<>''
 ), day_keys AS MATERIALIZED (
 SELECT DISTINCT organization_id,device_id,date_trunc('day',occurred_at,'UTC') bucket_start,provider,user_key FROM erased WHERE user_key<>''
 ), forgotten_hours AS (
 DELETE FROM public.readmodel_presence_account_hours a USING hour_keys k
 WHERE (a.organization_id,a.device_id,a.bucket_start,a.provider,a.user_key)=(k.organization_id,k.device_id,k.bucket_start,k.provider,k.user_key) RETURNING 1
 ), forgotten_days AS (
 DELETE FROM public.readmodel_presence_account_days a USING day_keys k
 WHERE (a.organization_id,a.device_id,a.bucket_start,a.provider,a.user_key)=(k.organization_id,k.device_id,k.bucket_start,k.provider,k.user_key) RETURNING 1
 ) SELECT count(*),coalesce(array_agg(DISTINCT date_trunc('hour',occurred_at,'UTC')),ARRAY[]::timestamptz[]) FROM erased`, org, device, subject, keys, day, end).Scan(&pass.Facts, &hours); err != nil {
		return conversationErasurePass{}, err
	}
	// A source-empty retry still repairs previously queued global invalidations.
	if err = tx.QueryRow(ctx, `SELECT coalesce(array_agg(DISTINCT bucket ORDER BY bucket),ARRAY[]::timestamptz[]) FROM (
 SELECT unnest($3::timestamptz[]) bucket UNION SELECT bucket_start FROM public.readmodel_work
 WHERE organization_id=$1 AND device_id=$2 AND device_scoped AND family='shadow' AND ((dirty_models&2)=2 OR ($6::boolean AND (dirty_models&1)=1))
 AND bucket_start>=$4 AND bucket_start<$5) h`, org, device, hours, day, end, repairAllModels).Scan(&hours); err != nil {
		return conversationErasurePass{}, err
	}
	if len(hours) > 24 || pass.Facts < 0 || pass.Facts > int64(maximum) {
		return conversationErasurePass{}, errors.New("conversation erasure exceeded its day bound")
	}
	if len(hours) > 0 {
		if repairAllModels {
			buckets := make([]readmodelBucket, len(hours))
			for i, hour := range hours {
				buckets[i] = readmodelBucket{OrganizationID: org, DeviceID: device, DeviceScoped: true, Family: "shadow", Start: hour}
			}
			if err = rebuildPresenceBuckets(ctx, tx, buckets); err != nil {
				return conversationErasurePass{}, err
			}
		}
		devices := make([]string, len(hours))
		for i := range devices {
			devices[i] = device
		}
		if _, err = tx.Exec(ctx, `SELECT public.rebuild_conversation_globals($1,$2::uuid[],$3::timestamptz[])`, org, devices, hours); err != nil {
			return conversationErasurePass{}, err
		}
		queries := []string{
			`DELETE FROM public.readmodel_work WHERE organization_id=$1 AND device_id=$2 AND device_scoped AND family='shadow' AND bucket_start=ANY($3::timestamptz[]) AND dirty_models=2`,
			`UPDATE public.readmodel_work SET dirty_models=1 WHERE organization_id=$1 AND device_id=$2 AND device_scoped AND family='shadow' AND bucket_start=ANY($3::timestamptz[]) AND dirty_models=3`,
		}
		if repairAllModels {
			queries = []string{`DELETE FROM public.readmodel_work WHERE organization_id=$1 AND device_id=$2 AND device_scoped AND family='shadow' AND bucket_start=ANY($3::timestamptz[]) AND dirty_models BETWEEN 1 AND 3`}
		}
		for _, query := range queries {
			if _, err = tx.Exec(ctx, query, org, device, hours); err != nil {
				return conversationErasurePass{}, err
			}
		}
	}
	if err = tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND collaborator_id=$3 AND occurred_at>=$4 AND occurred_at<$5)`, org, device, subject, day, end).Scan(&pass.SourceExhausted); err != nil {
		return conversationErasurePass{}, err
	}
	if selectDevice && pass.SourceExhausted {
		if err = tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.shadow_events WHERE organization_id=$1 AND collaborator_id=$2 AND occurred_at>=$3 AND occurred_at<$4)`, org, subject, day, end).Scan(&pass.SourceExhausted); err != nil {
			return conversationErasurePass{}, err
		}
	}
	if pass.Facts > 0 || len(hours) > 0 {
		if err = auditConversationErasureBatch(ctx, tx, org, subject, pass.Facts, 0); err != nil {
			return conversationErasurePass{}, err
		}
	}
	if checkpoint != nil {
		if err = checkpoint(ctx, tx, pass); err != nil {
			return conversationErasurePass{}, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return conversationErasurePass{}, err
	}
	return pass, nil
}

func auditConversationErasureBatch(ctx context.Context, tx pgx.Tx, org, subject string, facts, references int64) error {
	var id string
	if err := tx.QueryRow(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details)
 VALUES($1,'system','privacy.erase.batch',$2,jsonb_build_object('events',$3::bigint,'dlp_event_links',$4::bigint)) RETURNING id`, org, subject, facts, references).Scan(&id); err != nil {
		return err
	}
	return enqueuePrivacyAudit(ctx, tx, org, id)
}
