package app

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed readmodel_presence.sql
var readmodelPresenceSQL string

func initializeReadmodelPresence(ctx context.Context, tx pgx.Tx, role string) error {
	if err := initializePresenceSourceIndex(ctx, tx); err != nil {
		return err
	}
	tables := []string{"readmodel_presence_buckets", "readmodel_presence_hours", "readmodel_presence_day_buckets", "readmodel_presence_days"}
	var names []string
	for _, table := range tables {
		for n := range 16 {
			names = append(names, fmt.Sprintf("%s_h%02d", table, n))
		}
	}
	rows, err := tx.Query(ctx, `SELECT relname FROM pg_class WHERE relnamespace='milvago_storage'::regnamespace AND relname=ANY($1::text[])`, names)
	if err != nil {
		return err
	}
	prior, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	existing := make(map[string]bool, len(prior))
	for _, name := range prior {
		existing[name] = true
	}
	if err = initializeBoundedReadMigration(ctx, tx, readmodelPresenceSQL); err != nil {
		return err
	}
	for _, table := range tables {
		qualified := pgx.Identifier{"public", table}.Sanitize()
		if _, err = tx.Exec(ctx, `REVOKE ALL ON `+qualified+` FROM `+role); err != nil {
			return err
		}
		keys := []string{"organization_id", "device_id", "bucket_start"}
		if table == "readmodel_presence_hours" || table == "readmodel_presence_days" {
			keys = append(keys, "provider")
		}
		foreignKeys := []string{"organization_id", "device_id"}
		foreignTable := "public.devices"
		foreignColumns := []string{"organization_id", "id"}
		if table == "readmodel_presence_hours" || table == "readmodel_presence_days" {
			foreignKeys = append(foreignKeys, "bucket_start")
			foreignTable = "public.readmodel_presence_buckets"
			if table == "readmodel_presence_days" {
				foreignTable = "public.readmodel_presence_day_buckets"
			}
			foreignColumns = foreignKeys
		}
		var valid bool
		if err = tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='p' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_partkeydef(c.oid)='HASH (organization_id, device_id)'
 AND (SELECT count(*)=1 AND bool_and(policyname='tenant' AND cmd='ALL') FROM pg_policies WHERE schemaname='public' AND tablename=$2)
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent=c.oid)
 AND EXISTS(SELECT 1 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid
  WHERE k.conrelid=c.oid AND k.contype='p' AND NOT k.condeferrable AND k.convalidated AND i.indisvalid AND i.indisready
  AND i.indnkeyatts=cardinality($3::text[]) AND i.indnatts=cardinality($3::text[])
  AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=$3::text[])
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='f' AND k.confrelid=to_regclass($4)
  AND k.conparentid=0 AND k.confdeltype='c' AND k.convalidated AND NOT k.condeferrable
  AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=$5::text[]
  AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)=$6::text[])
 AND NOT has_table_privilege($1::regrole,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
 AND NOT has_any_column_privilege($1::regrole,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
 FROM pg_class c WHERE c.oid=to_regclass('public.'||$2)`, role, table, keys, foreignTable, foreignKeys, foreignColumns).Scan(&valid); err != nil {
			return err
		} else if !valid {
			return errors.New("presence model has incompatible ownership, persistence, security or keys")
		}
		for n := range 16 {
			name := fmt.Sprintf("%s_h%02d", table, n)
			leaf := pgx.Identifier{"milvago_storage", name}.Sanitize()
			if _, err = tx.Exec(ctx, `REVOKE ALL ON `+leaf+` FROM `+role); err != nil {
				return err
			}
			if !existing[name] {
				if err = initializeFactLeafVacuum(ctx, tx, leaf, table); err != nil {
					return err
				}
			}
			if err = tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity
 AND EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid AND inhparent=to_regclass($3))
 AND pg_get_expr(c.relpartbound,c.oid)=$4 AND NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=c.oid)
 AND NOT has_table_privilege($1::regrole,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
 AND NOT has_any_column_privilege($1::regrole,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
 FROM pg_class c WHERE c.oid=to_regclass($2)`, role, leaf, qualified, fmt.Sprintf("FOR VALUES WITH (modulus 16, remainder %d)", n)).Scan(&valid); err != nil {
				return err
			} else if !valid {
				return errors.New("presence model partition has incompatible ownership, persistence, security or bounds")
			}
		}
	}
	for _, index := range []struct {
		name, table string
		keys        int
		columns     []string
	}{
		{"readmodel_presence_buckets_expiry", "readmodel_presence_buckets", 4, []string{"organization_id", "valid_until", "device_id", "bucket_start"}},
		{"readmodel_presence_buckets_policy", "readmodel_presence_buckets", 4, []string{"organization_id", "retention_days", "device_id", "bucket_start"}},
		{"readmodel_presence_buckets_horizon", "readmodel_presence_buckets", 3, []string{"organization_id", "bucket_start", "device_id"}},
		{"readmodel_presence_hours_provider", "readmodel_presence_hours", 4, []string{"organization_id", "provider", "bucket_start", "device_id", "visits", "blocked", "first_seen", "last_seen"}},
		{"readmodel_presence_day_buckets_horizon", "readmodel_presence_day_buckets", 3, []string{"organization_id", "bucket_start", "device_id"}},
		{"readmodel_presence_days_provider", "readmodel_presence_days", 4, []string{"organization_id", "provider", "bucket_start", "device_id", "visits", "blocked", "first_seen", "last_seen"}},
	} {
		var valid bool
		if err = tx.QueryRow(ctx, `SELECT i.indisvalid AND i.indisready AND NOT i.indisunique AND am.amname='btree'
 AND i.indrelid=to_regclass('public.'||$2) AND i.indnkeyatts=$3 AND i.indnatts=cardinality($4::text[]) AND i.indpred IS NULL AND i.indexprs IS NULL
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=p.attnum ORDER BY p.n)=$4::text[]
 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am am ON am.oid=c.relam
 WHERE i.indexrelid=to_regclass('public.'||$1)`, index.name, index.table, index.keys, index.columns).Scan(&valid); err != nil {
			return err
		} else if !valid {
			return errors.New("presence model index has an incompatible definition")
		}
	}
	if _, err = tx.Exec(ctx, `REVOKE ALL ON public.readmodel_backfills FROM `+role); err != nil {
		return err
	}
	var checkpointSafe bool
	if err = tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity
 AND (SELECT count(*)=1 AND bool_and(policyname='tenant' AND cmd='ALL') FROM pg_policies WHERE schemaname='public' AND tablename='readmodel_backfills')
 AND EXISTS(SELECT 1 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype='p'
 AND NOT k.condeferrable AND k.convalidated AND i.indisvalid AND i.indisready AND i.indnatts=3 AND i.indnkeyatts=3
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','model','day'])
 AND NOT has_table_privilege($1::regrole,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
 AND NOT has_any_column_privilege($1::regrole,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
 FROM pg_class c WHERE c.oid='public.readmodel_backfills'::regclass`, role).Scan(&checkpointSafe); err != nil {
		return err
	} else if !checkpointSafe {
		return errors.New("readmodel checkpoint has incompatible ownership, persistence, security or keys")
	}
	if err := initializePresenceReads(ctx, tx, role); err != nil {
		return err
	}
	var runtimeRole string
	if err := tx.QueryRow(ctx, `SELECT rolname FROM pg_roles WHERE oid=$1::regrole`, role).Scan(&runtimeRole); err != nil {
		return err
	}
	return initializeReadmodelAccounts(ctx, tx, runtimeRole)
}

// The queue transaction already holds the shared privacy barrier and bucket
// marker. Rebuild from retained facts rather than incrementing counters, so a
// retry, deletion or late event produces the same exact result.
func rebuildPresenceBucket(ctx context.Context, tx pgx.Tx, bucket readmodelBucket) error {
	if !validPresenceBucket(bucket) {
		return errors.New("invalid presence source bucket")
	}
	var now time.Time
	var days int
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp(),days FROM public.readmodel_lock_parents($1) AS s(days)`, bucket.OrganizationID).Scan(&now, &days); err != nil {
		return err
	}
	if days < 1 || days > maxDataRetentionDays {
		return errors.New("invalid presence retention horizon")
	}
	cutoff := now.UTC().AddDate(0, 0, -days)
	end := bucket.Start.Add(time.Hour)
	if !end.After(now.UTC().AddDate(0, 0, -maxDataRetentionDays)) {
		// A coordinator can enqueue an old snapshot after partition retirement.
		// Do not recreate even an empty state beyond the hard admission horizon.
		if _, err := tx.Exec(ctx, `DELETE FROM public.readmodel_presence_buckets WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3`, bucket.OrganizationID, bucket.DeviceID, bucket.Start); err != nil {
			return err
		}
		return rebuildPresenceDays(ctx, tx, []readmodelBucket{bucket}, days)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_presence_buckets(organization_id,device_id,bucket_start,retention_days,built_at,valid_until,source_events)
 SELECT $1,$2,$3,$5::integer,clock_timestamp(),coalesce(min(occurred_at)+$5::integer*interval '24 hours','infinity'::timestamptz),count(*)
 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND occurred_at>=$3 AND occurred_at<$4 AND occurred_at>=$6 AND detector='presence'
 ON CONFLICT(organization_id,device_id,bucket_start) DO UPDATE SET retention_days=excluded.retention_days,built_at=excluded.built_at,valid_until=excluded.valid_until,source_events=excluded.source_events`,
		bucket.OrganizationID, bucket.DeviceID, bucket.Start, end, days, cutoff); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM public.readmodel_presence_hours WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3`, bucket.OrganizationID, bucket.DeviceID, bucket.Start); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO public.readmodel_presence_hours(organization_id,device_id,bucket_start,provider,visits,blocked,first_seen,last_seen)
 SELECT organization_id,device_id,$3,provider,count(*),count(*) FILTER(WHERE action='blocked'),min(occurred_at),max(occurred_at)
 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND occurred_at>=$3 AND occurred_at<$4 AND occurred_at>=$5 AND detector='presence'
 GROUP BY organization_id,device_id,provider`, bucket.OrganizationID, bucket.DeviceID, bucket.Start, end, cutoff)
	if err != nil {
		return err
	}
	identity, err := readReadmodelIdentityPolicy(ctx, tx, bucket.OrganizationID)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SELECT public.rebuild_presence_account_hours($1,$2,$3,$4)`, bucket.OrganizationID, []string{bucket.DeviceID}, []time.Time{bucket.Start}, identity.Days); err != nil {
		return err
	}
	return rebuildPresenceDays(ctx, tx, []readmodelBucket{bucket}, days)
}

func validPresenceBucket(bucket readmodelBucket) bool {
	return bucket.Family == "shadow" && bucket.DeviceScoped && readmodelUUIDPattern.MatchString(bucket.OrganizationID) && readmodelUUIDPattern.MatchString(bucket.DeviceID) && !bucket.Start.IsZero() && bucket.Start.Equal(bucket.Start.UTC().Truncate(time.Hour))
}
