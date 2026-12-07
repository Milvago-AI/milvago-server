package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func retireExpiredFactGroups(ctx context.Context, pool *pgxpool.Pool) error {
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	cutoff := now.UTC().AddDate(0, 0, -maxDataRetentionDays)
	drainUntil := time.Now().Add(5 * time.Second)
	for _, table := range []string{"dlp_decisions", "shadow_events", "detector_health", "events"} {
		if table == "shadow_events" {
			handled, err := retireConversationGlobalFactGroups(ctx, pool, drainUntil)
			if err != nil {
				return err
			}
			if handled {
				continue
			}
		}
		rows, err := pool.Query(ctx, `SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
 WHERE i.inhparent=to_regclass($1) AND c.relnamespace='milvago_storage'::regnamespace
 AND c.relname ~ $2 AND c.relname<$3 ORDER BY c.relname LIMIT 32`, "public."+table, "^"+table+"_d[0-9]{8}$", table+"_d"+cutoff.Format("20060102"))
		if err != nil {
			return err
		}
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, name := range names {
			day, err := time.Parse("20060102", name[len(table)+2:])
			if err != nil {
				return err
			}
			for batch := 0; batch < 32; batch++ {
				done, err := retireFactGroupDay(ctx, pool, table, day, cutoff)
				if err != nil {
					return err
				}
				if done || time.Now().After(drainUntil) {
					break
				}
			}
		}
		if table == "dlp_decisions" {
			for batch := 0; batch < 32; batch++ {
				removed, err := purgeExpiredDLPEventLinks(ctx, pool)
				if err != nil {
					return err
				}
				if removed < 5000 || time.Now().After(drainUntil) {
					break
				}
			}
		}
	}
	return retireExpiredAuditMonths(ctx, pool, cutoff)
}

// A committed global generation must be collected even when its source day is
// already absent from pg_inherits. Never enter legacy DROP after global storage
// has appeared, including during an incomplete or damaged protocol migration.
func retireConversationGlobalFactGroups(ctx context.Context, pool *pgxpool.Pool, drainUntil time.Time) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	var installed, ready bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('public.readmodel_conversation_global_epoch') IS NOT NULL,
 to_regclass('public.readmodel_conversation_global_retirement') IS NOT NULL
 AND to_regprocedure('public.advance_conversation_global_retirement(uuid,uuid,integer)') IS NOT NULL
 AND to_regprocedure('public.stage_conversation_global_retirement_keys(uuid,uuid,jsonb)') IS NOT NULL
 AND to_regprocedure('public.lock_conversation_global_retirement_stage(uuid,uuid)') IS NOT NULL`).Scan(&installed, &ready); err != nil {
		return false, err
	}
	if !installed {
		return false, nil
	}
	if !ready {
		return true, errors.New("global conversation retirement protocol is unavailable")
	}
	var lease string
	if err := pool.QueryRow(ctx, `SELECT pg_catalog.gen_random_uuid()::text`).Scan(&lease); err != nil {
		return true, err
	}
	for batch := 0; batch < 32; batch++ {
		done, err := advanceConversationGlobalPhysicalRetirement(ctx, pool, lease)
		if err != nil {
			return true, err
		}
		if done || time.Now().After(drainUntil) {
			break
		}
	}
	return true, nil
}

func retireExpiredAuditMonths(ctx context.Context, pool *pgxpool.Pool, cutoff time.Time) error {
	drainUntil := time.Now().Add(5 * time.Second)
	rows, err := pool.Query(ctx, `SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
 WHERE i.inhparent='public.audit'::regclass AND c.relnamespace='milvago_storage'::regnamespace
 AND c.relname ~ '^audit_m[0-9]{6}$' AND c.relname<$1 ORDER BY c.relname LIMIT 6`, "audit_m"+cutoff.UTC().Format("200601"))
	if err != nil {
		return err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, name := range names {
		month, err := time.Parse("200601", name[len("audit_m"):])
		if err != nil {
			return err
		}
		for batch := 0; batch < 32; batch++ {
			done, err := retireFactGroupDay(ctx, pool, "audit", month, cutoff)
			if err != nil {
				return err
			}
			if done || time.Now().After(drainUntil) {
				break
			}
		}
		if time.Now().After(drainUntil) {
			break
		}
	}
	return nil
}

// Both the dependent partition and the referenced fact disappear in one commit.
// DETACH checks incoming foreign keys; DROP CASCADE is deliberately never used.
func retireFactGroupDay(ctx context.Context, pool *pgxpool.Pool, table string, day, cutoff time.Time) (bool, error) {
	child, at := "", ""
	switch table {
	case "shadow_events":
		child, at = "shadow_content", "occurred_at"
	case "detector_health":
		child, at = "detector_candidate_observations", "received_at"
	case "events", "discovery_events":
		at = "occurred_at"
	case "audit":
		at = "occurred_at"
	case "dlp_decisions":
		at = "occurred_at"
	default:
		return false, errors.New("invalid retirement group")
	}
	day = day.UTC()
	end := day.AddDate(0, 0, 1)
	suffix := "_d" + day.Format("20060102")
	if table == "audit" {
		if day.Day() != 1 {
			return false, errors.New("audit retirement requires a complete UTC month")
		}
		end = day.AddDate(0, 1, 0)
		suffix = "_m" + day.Format("200601")
	}
	if !day.Equal(time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.UTC)) || end.After(cutoff) {
		return false, errors.New("fact group is not fully outside the admission horizon")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	var expired bool
	if err = tx.QueryRow(ctx, `SELECT $1::timestamptz<=clock_timestamp()-make_interval(days=>$2)`, end, maxDataRetentionDays).Scan(&expired); err != nil {
		return false, err
	}
	if !expired {
		return false, errors.New("retirement cutoff exceeds the database admission horizon")
	}
	group := []string{table}
	if child != "" {
		group = []string{child, table}
	}
	for _, relation := range group {
		if relation == "discovery_events" {
			err = validateTemporalParent(ctx, tx)
		} else {
			err = validateFactStorageParent(ctx, tx, "public", relation)
		}
		if err != nil {
			return false, err
		}
	}
	root := table + suffix
	var attached bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=to_regclass($1) AND inhparent=to_regclass($2))`, "milvago_storage."+root, "public."+table).Scan(&attached); err != nil {
		return false, err
	}
	if !attached {
		return true, tx.Commit(ctx)
	}
	var relations []string
	for _, relation := range group {
		name := relation + suffix
		var exists bool
		if err = tx.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, "milvago_storage."+name).Scan(&exists); err != nil {
			return false, err
		}
		if !exists {
			continue
		}
		if relation == "discovery_events" {
			err = createTemporalDay(ctx, tx, "public.discovery_events", day)
		} else {
			spec, _ := factStorageTable(relation)
			err = createStorageDay(ctx, tx, "public."+relation, spec.at, day)
		}
		if err != nil {
			return false, err
		}
		relations = append(relations, relation)
	}
	rows, err := tx.Query(ctx, `SELECT id::text FROM public.organizations ORDER BY id`)
	if err != nil {
		return false, err
	}
	organizations, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return false, err
	}
	pending := false
	for _, org := range organizations {
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, org); err != nil {
			return false, err
		}
		var removedRoots int64
		var ready bool
		if table == "shadow_events" {
			ready, err = retireReadmodelRange(ctx, tx, org, table, day, end)
		} else {
			ready, err = retireReadmodelRangeMeasured(ctx, tx, org, table, day, end, false, "", false, &removedRoots)
		}
		if err != nil {
			return false, err
		}
		if !ready || removedRoots > 0 {
			pending = true
			if table != "shadow_events" {
				// One organization contributes at most one 5000-root deletion
				// batch. Releasing it here also bounds cross-tenant preparation.
				break
			}
			continue
		}
		if table == "shadow_events" {
			// The relay supplies each decision's own date to its native cascade.
			// Receipts remain intact, including when its decision partition is gone.
			tag, err := tx.Exec(ctx, `WITH due AS MATERIALIZED (SELECT organization_id,device_id,event_id,event_occurred_at,id,occurred_at FROM public.dlp_event_links
 WHERE organization_id=$1 AND event_occurred_at>=$2 AND event_occurred_at<$3
 ORDER BY event_occurred_at LIMIT 5000 FOR UPDATE SKIP LOCKED)
 DELETE FROM public.dlp_event_links d USING due WHERE (d.organization_id,d.device_id,d.event_id,d.event_occurred_at,d.id,d.occurred_at)
 =(due.organization_id,due.device_id,due.event_id,due.event_occurred_at,due.id,due.occurred_at)`, org, day, end)
			if err != nil {
				return false, err
			}
			if tag.RowsAffected() > 0 {
				if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details) VALUES($1,'system','retention.purge','organization',jsonb_build_object('dlp_event_links',$2::bigint))`, org, tag.RowsAffected()); err != nil {
					return false, err
				}
			}
			var remaining bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.dlp_event_links WHERE organization_id=$1 AND event_occurred_at>=$2 AND event_occurred_at<$3)`, org, day, end).Scan(&remaining); err != nil {
				return false, err
			}
			pending = pending || remaining
		}
		if table == "audit" {
			tag, err := tx.Exec(ctx, `WITH due AS MATERIALIZED (SELECT organization_id,audit_id FROM public.privacy_audit_outbox
 WHERE organization_id=$1 AND audit_occurred_at>=$2 AND audit_occurred_at<$3 ORDER BY audit_occurred_at,audit_id LIMIT 5000 FOR UPDATE SKIP LOCKED)
 DELETE FROM public.privacy_audit_outbox q USING due WHERE (q.organization_id,q.audit_id)=(due.organization_id,due.audit_id)`, org, day, end)
			if err != nil {
				return false, err
			}
			if tag.RowsAffected() > 0 {
				if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details) VALUES($1,'system','retention.purge','organization',jsonb_build_object('sensitive_outbox',$2::bigint))`, org, tag.RowsAffected()); err != nil {
					return false, err
				}
				// Source DDL belongs to a later pass even after the last relay
				// row, keeping this purge out of the credential-table fence.
				return false, tx.Commit(ctx)
			}
			var remaining bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.privacy_audit_outbox WHERE organization_id=$1 AND audit_occurred_at>=$2 AND audit_occurred_at<$3)`, org, day, end).Scan(&remaining); err != nil {
				return false, err
			}
			pending = pending || remaining
		}
	}
	if pending {
		return false, tx.Commit(ctx)
	}
	if table != "shadow_events" {
		// Release every privacy/source/model pin before queuing the native FK
		// namespace fence. Expired cleanup can resume if this final TRY defers.
		if err = tx.Commit(ctx); err != nil {
			return false, err
		}
		return finalizeFactGroupRetirement(ctx, pool, table, day, end, relations)
	}
	for _, org := range organizations {
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, org); err != nil {
			return false, err
		}
		var present bool
		query := `SELECT EXISTS(SELECT 1 FROM public.` + pgx.Identifier{table}.Sanitize() + ` WHERE organization_id=$1 AND ` + pgx.Identifier{at}.Sanitize() + `>=$2 AND ` + pgx.Identifier{at}.Sanitize() + `<$3)`
		if err = tx.QueryRow(ctx, query, org, day, end).Scan(&present); err != nil {
			return false, err
		}
		if present {
			if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details) VALUES($1,'system','retention.partition.drop',$2,jsonb_build_object('from',$3::timestamptz,'to',$4::timestamptz,'partitions',$5::int))`, org, table, day, end, len(relations)); err != nil {
				return false, err
			}
		}
	}
	for _, relation := range relations {
		qualified := pgx.Identifier{"milvago_storage", relation + suffix}.Sanitize()
		if _, err = tx.Exec(ctx, `DELETE FROM milvago_storage.temporal_statistics WHERE table_oid=to_regclass($1)`, qualified); err != nil {
			return false, err
		}
		if _, err = tx.Exec(ctx, `ALTER TABLE public.`+pgx.Identifier{relation}.Sanitize()+` DETACH PARTITION `+qualified+`; DROP TABLE `+qualified); err != nil {
			return false, err
		}
	}
	return true, tx.Commit(ctx)
}

// Partition DROP does not fire row triggers. Collect its obsolete live links in
// small commits afterwards, retaining the benefit of dropping the facts at once.
func purgeExpiredDLPEventLinks(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `SELECT id::text FROM public.organizations ORDER BY id`)
	if err != nil {
		return 0, err
	}
	organizations, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, err
	}
	var removed int64
	for _, org := range organizations {
		if removed >= 5000 {
			break
		}
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, org); err != nil {
			return 0, err
		}
		tag, err := tx.Exec(ctx, `WITH due AS MATERIALIZED (
 SELECT organization_id,device_id,event_id,event_occurred_at,id,occurred_at FROM public.dlp_event_links
 WHERE organization_id=$1 AND occurred_at<((date_trunc('day',statement_timestamp() AT TIME ZONE 'UTC')-make_interval(days=>$2)) AT TIME ZONE 'UTC')
 ORDER BY occurred_at LIMIT $3 FOR UPDATE SKIP LOCKED)
 DELETE FROM public.dlp_event_links d USING due WHERE (d.organization_id,d.device_id,d.event_id,d.event_occurred_at,d.id,d.occurred_at)
 =(due.organization_id,due.device_id,due.event_id,due.event_occurred_at,due.id,due.occurred_at)`, org, maxDataRetentionDays, 5000-removed)
		if err != nil {
			return 0, err
		}
		if tag.RowsAffected() > 0 {
			if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details)
 VALUES($1,'system','retention.purge','organization',jsonb_build_object('dlp_event_links',$2::bigint))`, org, tag.RowsAffected()); err != nil {
				return 0, err
			}
		}
		removed += tag.RowsAffected()
	}
	return removed, tx.Commit(ctx)
}
