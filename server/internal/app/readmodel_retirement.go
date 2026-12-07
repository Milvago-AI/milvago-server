package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// DROP never executes source row triggers. Drain derived state before the final
// physical removal, in the same privacy/checkpoint/queue/model lock order as
// backfill and publication. Each transaction deletes at most 5,000 roots here.
func retireReadmodelRange(ctx context.Context, tx pgx.Tx, org, source string, from, to time.Time) (bool, error) {
	return retireReadmodelRangeCoordinated(ctx, tx, org, source, from, to, false)
}

func retireReadmodelRangeCoordinated(ctx context.Context, tx pgx.Tx, org, source string, from, to time.Time, committedGlobal bool) (bool, error) {
	return retireReadmodelRangeMode(ctx, tx, org, source, from, to, committedGlobal, "", false)
}

// Shared global collection requires its private transaction-owned staging proof.
// The final exclusive transition uses a zero root budget: it verifies emptiness
// and removes only the already-drained calendar checkpoints.
func retireReadmodelRangeMode(ctx context.Context, tx pgx.Tx, org, source string, from, to time.Time, committedGlobal bool, stagingLease string, checkOnly bool) (bool, error) {
	return retireReadmodelRangeMeasured(ctx, tx, org, source, from, to, committedGlobal, stagingLease, checkOnly, nil)
}

// Report actual deleted roots so callers can commit each nonempty batch before
// visiting another organization or attempting the native partition fence.
func retireReadmodelRangeMeasured(ctx context.Context, tx pgx.Tx, org, source string, from, to time.Time, committedGlobal bool, stagingLease string, checkOnly bool, removedRoots *int64) (bool, error) {
	if removedRoots != nil {
		*removedRoots = 0
	}
	families := map[string][]string{
		"shadow_events": {"shadow", "content"}, "dlp_decisions": {"dlp"},
		"events": {"legacy"}, "detector_health": {"health"},
		"discovery_events": {"discovery"}, "audit": {"audit"},
	}[source]
	if len(families) == 0 || !from.Before(to) || !readmodelUUIDPattern.MatchString(org) {
		return false, errors.New("invalid readmodel retirement range")
	}
	if (stagingLease != "" || checkOnly) && (!committedGlobal || source != "shadow_events") || stagingLease != "" && !readmodelUUIDPattern.MatchString(stagingLease) {
		return false, errors.New("invalid global readmodel collection mode")
	}
	rootLimit := int64(5000)
	if checkOnly {
		rootLimit = 0
	}
	var installed, presence, conversations, chronology, globals, routing bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.readmodel_work') IS NOT NULL,
 to_regclass('public.readmodel_presence_buckets') IS NOT NULL,
 to_regclass('public.readmodel_conversation_correlations') IS NOT NULL,
 to_regclass('public.readmodel_conversation_starts') IS NOT NULL,
 to_regclass('public.readmodel_conversation_global_epoch') IS NOT NULL,to_regclass('public.readmodel_conversation_routes') IS NOT NULL`).Scan(&installed, &presence, &conversations, &chronology, &globals, &routing); err != nil {
		return false, err
	}
	if committedGlobal && !globals {
		return false, errors.New("global readmodel collection storage is unavailable")
	}
	if source == "shadow_events" && globals {
		if !committedGlobal {
			return false, errors.New("global conversation storage requires coordinated physical retirement")
		}
		if stagingLease != "" {
			if _, err := tx.Exec(ctx, `SELECT public.require_conversation_global_retirement_stage($1,$2)`, org, stagingLease); err != nil {
				return false, err
			}
		}
		var ready bool
		if err := tx.QueryRow(ctx, `WITH key AS(SELECT hashtextextended('milvago.global-conversation/org/'||$1::uuid::text,0) AS id)
 SELECT EXISTS(SELECT 1 FROM public.readmodel_conversation_global_epoch e,key k
 WHERE e.organization_id=$1 AND e.phase='committed' AND e.retiring_day=$2 AND e.retiring_day+interval '24 hours'=$3
 AND EXISTS(SELECT 1 FROM public.readmodel_conversation_global_retirement r WHERE r.organization_id=e.organization_id AND r.generation=e.generation AND r.stream=2)
 AND ($6::boolean OR EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='advisory' AND l.objsubid=1 AND l.mode='ExclusiveLock'
 AND l.classid=((k.id>>32)&4294967295)::oid AND l.objid=(k.id&4294967295)::oid AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database()))))
 AND to_regclass($4) IS NULL AND to_regclass($5) IS NULL`, org, from, to, "milvago_storage.shadow_events_d"+from.UTC().Format("20060102"), "milvago_storage.shadow_content_d"+from.UTC().Format("20060102"), stagingLease != "").Scan(&ready); err != nil {
			return false, err
		}
		if !ready || !installed || !presence || !conversations || !chronology {
			return false, errors.New("global conversation collection is not committed or coordinated")
		}
	}
	if !installed {
		return true, nil
	}
	var expired bool
	if err := tx.QueryRow(ctx, `SELECT $1::timestamptz<=statement_timestamp()-1095*interval '24 hours'`, to).Scan(&expired); err != nil {
		return false, err
	} else if !expired {
		return false, errors.New("readmodel retirement exceeds the database admission horizon")
	}
	if err := sharedBarrier(ctx, tx, org, true); err != nil {
		return false, err
	}
	if source == "detector_health" {
		ready, removed, err := retireHealthProjectionRange(ctx, tx, org, from, to)
		if removedRoots != nil {
			*removedRoots = removed
		}
		if err != nil || !ready || removed > 0 {
			return ready, err
		}
	}
	if source == "shadow_events" && presence {
		// A backfill owns its checkpoint before enqueuing. Do not wait for that
		// checkpoint after taking any queue lock, or delete its in-flight cursor.
		rows, err := tx.Query(ctx, `SELECT day FROM public.readmodel_backfills WHERE organization_id=$1 AND model IN ('presence_v1','presence_v2','conversation_corr_v1','conversation_global_v3')
 AND day>=($2::timestamptz AT TIME ZONE 'UTC')::date AND day<($3::timestamptz AT TIME ZONE 'UTC')::date
 ORDER BY day,model FOR UPDATE SKIP LOCKED`, org, from, to)
		if err != nil {
			return false, err
		}
		locked, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
		if err != nil {
			return false, err
		}
		var total int
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_backfills WHERE organization_id=$1 AND model IN ('presence_v1','presence_v2','conversation_corr_v1','conversation_global_v3')
 AND day>=($2::timestamptz AT TIME ZONE 'UTC')::date AND day<($3::timestamptz AT TIME ZONE 'UTC')::date`, org, from, to).Scan(&total); err != nil {
			return false, err
		}
		if len(locked) != total {
			return false, nil
		}
	}
	tag, err := tx.Exec(ctx, `WITH due AS MATERIALIZED (
 SELECT organization_id,device_id,device_scoped,family,bucket_start FROM public.readmodel_work
 WHERE organization_id=$1 AND family=ANY($2::text[]) AND bucket_start>=$3 AND bucket_start<$4
 ORDER BY device_id,device_scoped,family,bucket_start LIMIT $5 FOR UPDATE SKIP LOCKED)
 DELETE FROM public.readmodel_work w USING due d WHERE (w.organization_id,w.device_id,w.device_scoped,w.family,w.bucket_start)
 =(d.organization_id,d.device_id,d.device_scoped,d.family,d.bucket_start)`, org, families, from, to, rootLimit)
	if err != nil {
		return false, err
	}
	removed := tag.RowsAffected()
	if removedRoots != nil {
		*removedRoots = removed
	}
	var pending bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_work WHERE organization_id=$1 AND family=ANY($2::text[])
 AND bucket_start>=$3 AND bucket_start<$4)`, org, families, from, to).Scan(&pending); err != nil {
		return false, err
	}
	var models int64
	if !pending && source == "shadow_events" && presence {
		tag, err = tx.Exec(ctx, `WITH due AS MATERIALIZED (
 SELECT organization_id,device_id,bucket_start FROM public.readmodel_presence_buckets WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$3
 ORDER BY device_id,bucket_start LIMIT $4 FOR UPDATE SKIP LOCKED)
 DELETE FROM public.readmodel_presence_buckets b USING due d WHERE (b.organization_id,b.device_id,b.bucket_start)=(d.organization_id,d.device_id,d.bucket_start)`, org, from, to, rootLimit-removed)
		if err != nil {
			return false, err
		}
		models = tag.RowsAffected()
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_presence_buckets WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$3)`, org, from, to).Scan(&pending); err != nil {
			return false, err
		}
		if !pending {
			tag, err = tx.Exec(ctx, `WITH due AS MATERIALIZED (
 SELECT organization_id,device_id,bucket_start FROM public.readmodel_presence_day_buckets WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$3
 ORDER BY bucket_start,device_id LIMIT $4 FOR UPDATE SKIP LOCKED)
 DELETE FROM public.readmodel_presence_day_buckets b USING due d WHERE (b.organization_id,b.device_id,b.bucket_start)=(d.organization_id,d.device_id,d.bucket_start)`, org, from, to, rootLimit-removed-models)
			if err != nil {
				return false, err
			}
			models += tag.RowsAffected()
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_presence_day_buckets WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$3)`, org, from, to).Scan(&pending); err != nil {
				return false, err
			}
		}
		if !pending {
			if conversations {
				tag, err = tx.Exec(ctx, `WITH due AS MATERIALIZED (
 SELECT tableoid,ctid FROM public.readmodel_conversation_correlations
 WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$3
 ORDER BY bucket_start,device_id,source,tool,provider,correlation_id LIMIT $4 FOR UPDATE SKIP LOCKED)
 DELETE FROM public.readmodel_conversation_correlations c USING due d WHERE c.tableoid=d.tableoid AND c.ctid=d.ctid`, org, from, to, rootLimit-removed-models)
				if err != nil {
					return false, err
				}
				models += tag.RowsAffected()
				if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_conversation_correlations
 WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$3)`, org, from, to).Scan(&pending); err != nil {
					return false, err
				}
			}
		}
		if !pending && chronology {
			tag, err = tx.Exec(ctx, `WITH due AS MATERIALIZED (
 SELECT tableoid,ctid FROM public.readmodel_conversation_starts
 WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$3
 ORDER BY bucket_start,device_id,source,tool,provider,initial_key LIMIT $4 FOR UPDATE SKIP LOCKED)
 DELETE FROM public.readmodel_conversation_starts c USING due d WHERE c.tableoid=d.tableoid AND c.ctid=d.ctid`, org, from, to, rootLimit-removed-models)
			if err != nil {
				return false, err
			}
			models += tag.RowsAffected()
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_conversation_starts
 WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$3)`, org, from, to).Scan(&pending); err != nil {
				return false, err
			}
		}

		if !pending && routing {
			for _, table := range []string{"readmodel_conversation_routes", "readmodel_conversation_route_hours"} {
				qualified := pgx.Identifier{"public", table}.Sanitize()
				tag, err = tx.Exec(ctx, `WITH due AS MATERIALIZED (SELECT tableoid,ctid FROM `+qualified+`
 WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$3 ORDER BY bucket_start,device_id LIMIT $4 FOR UPDATE SKIP LOCKED)
 DELETE FROM `+qualified+` c USING due d WHERE c.tableoid=d.tableoid AND c.ctid=d.ctid`, org, from, to, rootLimit-removed-models)
				if err != nil {
					return false, err
				}
				models += tag.RowsAffected()
				if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM `+qualified+` WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$3)`, org, from, to).Scan(&pending); err != nil {
					return false, err
				}
				if pending {
					break
				}
			}
		}
		if !pending {
			if _, err = tx.Exec(ctx, `DELETE FROM public.readmodel_backfills WHERE organization_id=$1 AND model IN ('presence_v1','presence_v2','conversation_corr_v1','conversation_global_v3')
 AND day>=($2::timestamptz AT TIME ZONE 'UTC')::date AND day<($3::timestamptz AT TIME ZONE 'UTC')::date`, org, from, to); err != nil {
				return false, err
			}
		}
	}
	if removedRoots != nil {
		*removedRoots = removed + models
	}
	if removed+models > 0 {
		if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details)
 VALUES($1,'system','retention.purge','organization',jsonb_build_object('readmodel_work',$2::bigint,'readmodel_presence_headers',$3::bigint))`, org, removed, models); err != nil {
			return false, err
		}
	}
	return !pending, nil
}
