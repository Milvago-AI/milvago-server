package app

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed readmodel_health_provider_backfill.sql
var readmodelHealthProviderBackfillSQL string

func healthProviderBackfillRetirementReady(ctx context.Context, tx pgx.Tx, org string, from, to time.Time) (bool, error) {
	var installed bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.health_provider_backfills') IS NOT NULL`).Scan(&installed); err != nil {
		return false, err
	}
	if !installed {
		return true, nil
	}
	var ready bool
	err := tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.health_provider_backfills WHERE organization_id=$1
 AND day>=($2::timestamptz AT TIME ZONE 'UTC')::date AND day<($3::timestamptz AT TIME ZONE 'UTC')::date)`, org, from, to).Scan(&ready)
	return ready, err
}

func retireHealthProviderBackfill(ctx context.Context, tx pgx.Tx, org string, from, to time.Time) (int64, bool, error) {
	ready, err := healthProviderBackfillRetirementReady(ctx, tx, org, from, to)
	if err != nil || ready {
		return 0, ready, err
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.health_provider_backfills IN ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return 0, false, err
	}
	var unsafe bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f' AND confrelid='public.health_provider_backfills'::regclass)
 OR EXISTS(SELECT 1 FROM pg_trigger WHERE NOT tgisinternal AND tgrelid='public.health_provider_backfills'::regclass)`).Scan(&unsafe); err != nil {
		return 0, false, err
	}
	if unsafe {
		return 0, false, errors.New("provider backfill retirement has unsupported dependent artifacts")
	}
	tag, err := tx.Exec(ctx, `WITH page AS MATERIALIZED(SELECT day FROM public.health_provider_backfills WHERE organization_id=$1
 AND day>=($2::timestamptz AT TIME ZONE 'UTC')::date AND day<($3::timestamptz AT TIME ZONE 'UTC')::date
 ORDER BY day LIMIT 1 FOR UPDATE SKIP LOCKED)
 DELETE FROM public.health_provider_backfills b USING page p WHERE b.organization_id=$1 AND b.day=p.day`, org, from, to)
	if err != nil {
		return 0, false, err
	}
	removed := tag.RowsAffected()
	if removed > 1 {
		return 0, false, errors.New("provider backfill retirement exceeded its cursor bound")
	}
	if removed > 0 {
		if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details)
 VALUES($1,'system','retention.purge','organization',jsonb_build_object('health_provider_backfills',$2::bigint))`, org, removed); err != nil {
			return 0, false, err
		}
	}
	return removed, false, nil
}

func initializeHealthProviderBackfill(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid provider backfill principals")
	}
	if err := initializeBoundedReadMigration(ctx, tx, readmodelHealthProviderBackfillSQL); err != nil {
		return err
	}
	roles := []string{runtimeRole, projectorRole}
	if err := restrictConversationGlobalRelation(ctx, tx, "public.health_provider_backfills", roles); err != nil {
		return err
	}
	return validateConversationGlobalRelation(ctx, tx, conversationGlobalRelation{
		name: "health_provider_backfills", columns: []string{"organization_id", "day", "minimum_window", "window_end", "device_id", "report_id", "received_at", "cursor_set", "complete", "updated_at"},
		keys: []string{"organization_id", "day"}, checks: []string{"isfinite(day)", "isfinite(minimum_window)", "isfinite(window_end)", "isfinite(received_at)", "isfinite(updated_at)",
			"NOT cursor_set OR (received_at>=day::timestamp AT TIME ZONE 'UTC' AND received_at<(day+1)::timestamp AT TIME ZONE 'UTC')"},
		foreign: []conversationGlobalForeignKey{{"organizations", []string{"organization_id"}, []string{"id"}}},
	}, roles)
}

const healthProviderBackfillPrefixSQL = `SELECT device_id,id,received_at,window_end FROM public.detector_health
 WHERE organization_id=$1 AND received_at>=$2 AND received_at<$3 AND window_end>=$4
 AND payload ? 'providers' AND (payload->'providers') NOT IN ('[]'::jsonb,'null'::jsonb)`

type healthProviderBackfillKey struct {
	Device string    `json:"device"`
	ID     string    `json:"id"`
	At     time.Time `json:"at"`
	End    time.Time `json:"end"`
}

// A separate private namespace deliberately ignores completed candidate-only
// cursors. This enumerates sparse provider source keys; it never certifies ACKs.
func enqueueHealthProviderBackfill(ctx context.Context, pool *pgxpool.Pool, org string, day time.Time) (pass healthBackfillPass, resultErr error) {
	if !readmodelUUIDPattern.MatchString(org) || day.IsZero() || day.Year() < 1 || day.Year() > 9999 || !day.Equal(day.UTC().Truncate(24*time.Hour)) {
		return pass, errors.New("invalid provider backfill day")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	defer func() {
		if resultErr != nil {
			pass = healthBackfillPass{}
			if conversationRetirementLockBusy(resultErr) {
				pass, resultErr = healthBackfillPass{Waiting: true}, nil
			}
		}
	}()
	tx, err := beginReadmodelWork(ctx, pool, org)
	if err != nil {
		return pass, err
	}
	defer rollbackReadmodelWork(tx)
	active, err := requireHealthProviderObservationWriters(ctx, tx, org)
	if err != nil {
		return pass, err
	}
	if !active {
		return pass, errors.New("provider backfill requires the complete aggregate protocol")
	}
	if err = requireReadmodelHealthProducer(ctx, tx); err != nil {
		return pass, err
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.detector_health,public.health_projection_work,public.health_provider_backfills IN ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return pass, err
	}
	var unsafe bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f' AND confrelid IN(
 'public.health_provider_backfills'::regclass,'public.health_projection_work'::regclass))
 OR EXISTS(SELECT 1 FROM pg_trigger WHERE NOT tgisinternal AND tgrelid IN(
 'public.health_provider_backfills'::regclass,'public.health_projection_work'::regclass))`).Scan(&unsafe); err != nil {
		return pass, err
	}
	if unsafe {
		return pass, errors.New("provider backfill has unsupported dependent artifacts")
	}
	if err = validateConversationGlobalIndexContract(ctx, tx, "detector_health", conversationGlobalIndex{
		"detector_health_provider_window", []string{"organization_id", "window_end", "device_id", "id", "received_at"}, []string{"expires_at"},
		"payload ? 'providers' AND (payload->'providers') NOT IN ('[]'::jsonb,'null'::jsonb)",
	}); err != nil {
		return pass, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.health_provider_backfills
 (organization_id,day,minimum_window,window_end,device_id,report_id,received_at,cursor_set,complete,updated_at)
 VALUES($1,$2,statement_timestamp()-interval '336 hours','1970-01-01Z','00000000-0000-0000-0000-000000000000',
 '00000000-0000-0000-0000-000000000000','1970-01-01Z',false,false,statement_timestamp()) ON CONFLICT DO NOTHING`, org, day); err != nil {
		return pass, err
	}
	var minimum time.Time
	var cursor healthProviderBackfillKey
	var cursorSet bool
	if err = tx.QueryRow(ctx, `SELECT minimum_window,window_end,device_id::text,report_id::text,received_at,cursor_set,complete
 FROM public.health_provider_backfills WHERE organization_id=$1 AND day=$2 FOR UPDATE NOWAIT`, org, day).Scan(
		&minimum, &cursor.End, &cursor.Device, &cursor.ID, &cursor.At, &cursorSet, &pass.Complete); err != nil {
		return pass, err
	}
	if pass.Complete {
		if err = tx.Commit(ctx); err != nil {
			return healthBackfillPass{}, err
		}
		return pass, nil
	}
	query := healthProviderBackfillPrefixSQL
	args := []any{org, day, day.AddDate(0, 0, 1), minimum}
	if cursorSet {
		query += ` AND (window_end,device_id,id,received_at)>($5::timestamptz,$6::uuid,$7::uuid,$8::timestamptz)`
		args = append(args, cursor.End, cursor.Device, cursor.ID, cursor.At)
	}
	query += ` ORDER BY window_end,device_id,id,received_at LIMIT 32`
	query = `WITH page AS MATERIALIZED(` + query + `) SELECT coalesce(jsonb_agg(jsonb_build_object('device',device_id,'id',id,'at',received_at,'end',window_end)
 ORDER BY window_end,device_id,id,received_at),'[]'::jsonb) FROM page`
	var keys []byte
	if err = tx.QueryRow(ctx, query, args...).Scan(&keys); err != nil {
		return pass, err
	}
	if len(keys) > 16384 {
		return pass, errors.New("provider backfill exceeded its key envelope")
	}
	var page []healthProviderBackfillKey
	if err = json.Unmarshal(keys, &page); err != nil {
		return pass, err
	}
	pass.Reports = len(page)
	if pass.Reports > 32 {
		return healthBackfillPass{}, errors.New("provider backfill exceeded its report bound")
	}
	if pass.Reports == 0 {
		if _, err = tx.Exec(ctx, `UPDATE public.health_provider_backfills SET complete=true,updated_at=statement_timestamp()
 WHERE organization_id=$1 AND day=$2`, org, day); err != nil {
			return pass, err
		}
		pass.Complete = true
	} else {
		var locked int
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_lock_devices($1,ARRAY(
 SELECT DISTINCT device FROM jsonb_to_recordset($2::jsonb)k(device uuid) ORDER BY device),false)`, org, keys).Scan(&locked); err != nil {
			return pass, err
		}
		devices := map[string]bool{}
		for _, key := range page {
			devices[key.Device] = true
		}
		if locked != len(devices) {
			return pass, errors.New("provider backfill devices changed")
		}
		if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,dirty_models)
 SELECT DISTINCT $1::uuid,k.device,true,'health',date_trunc('hour',k.at,'UTC'),3 FROM jsonb_to_recordset($2::jsonb)k(device uuid,at timestamptz)
 ORDER BY k.device,date_trunc('hour',k.at,'UTC') ON CONFLICT ON CONSTRAINT readmodel_work_pkey
 DO UPDATE SET dirty_models=readmodel_work.dirty_models|excluded.dirty_models
 WHERE readmodel_work.dirty_models<>(readmodel_work.dirty_models|excluded.dirty_models)`, org, keys); err != nil {
			return pass, err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO public.health_projection_work(organization_id,device_id,report_id,received_at,bucket_start,queued_at)
 SELECT $1::uuid,k.device,k.id,k.at,date_trunc('hour',k.at,'UTC'),statement_timestamp()
 FROM jsonb_to_recordset($2::jsonb)k(device uuid,id uuid,at timestamptz) ORDER BY k.device,k.id,k.at ON CONFLICT DO NOTHING`, org, keys); err != nil {
			return pass, err
		}
		last := page[len(page)-1]
		if _, err = tx.Exec(ctx, `UPDATE public.health_provider_backfills SET window_end=$3,device_id=$4,report_id=$5,received_at=$6,
 cursor_set=true,updated_at=statement_timestamp() WHERE organization_id=$1 AND day=$2`, org, day, last.End, last.Device, last.ID, last.At); err != nil {
			return pass, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return healthBackfillPass{}, err
	}
	return pass, nil
}
