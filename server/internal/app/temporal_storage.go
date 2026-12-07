package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func requirePartitionLockBudget(ctx context.Context, pool *pgxpool.Pool) error {
	var sufficient bool
	if err := pool.QueryRow(ctx, `SELECT current_setting('max_locks_per_transaction')::integer>=1024`).Scan(&sufficient); err != nil {
		return err
	}
	if !sufficient {
		return errors.New("partitioned storage requires max_locks_per_transaction>=1024; configure PostgreSQL and restart it before migration or API startup")
	}
	return nil
}

// Runtime credentials never receive either schema's privileges. The source
// stays authoritative until the copy and its checkpoint are complete.
func initializeTemporalStorage(ctx context.Context, tx pgx.Tx, role string) error {
	if err := initializeBoundedReadMigration(ctx, tx, `CREATE SCHEMA IF NOT EXISTS milvago_storage;
DO $owner$ BEGIN
 IF (SELECT nspowner<>current_user::regrole FROM pg_namespace WHERE nspname='milvago_storage') THEN
  RAISE EXCEPTION 'storage schema must belong to the migration principal';
 END IF;
END $owner$;
REVOKE ALL ON SCHEMA milvago_storage FROM PUBLIC,`+role+`;
CREATE TABLE IF NOT EXISTS milvago_storage.temporal_backfills (
 relation text PRIMARY KEY CHECK(relation='discovery_events'),
 organization_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
 event_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
 cursor_set boolean NOT NULL DEFAULT false,
 copied_rows bigint NOT NULL DEFAULT 0,
 copy_complete boolean NOT NULL DEFAULT false,
 complete boolean NOT NULL DEFAULT false,
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON milvago_storage.temporal_backfills FROM PUBLIC,`+role+`;
CREATE TABLE IF NOT EXISTS milvago_storage.temporal_statistics (
 table_oid oid PRIMARY KEY, analyzed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON milvago_storage.temporal_statistics FROM PUBLIC,`+role+`;
CREATE OR REPLACE FUNCTION public.milvago_temporal_storage_ready() RETURNS boolean
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $ready$
 SELECT EXISTS(SELECT 1 FROM milvago_storage.temporal_backfills WHERE relation='discovery_events' AND complete)
 AND EXISTS(SELECT 1 FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
 WHERE i.inhparent=to_regclass('public.discovery_events') AND c.relname='discovery_events_d'||to_char(now() AT TIME ZONE 'UTC','YYYYMMDD'))
$ready$;
REVOKE ALL ON FUNCTION public.milvago_temporal_storage_ready() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.milvago_temporal_storage_ready() TO `+role+`;
INSERT INTO milvago_storage.temporal_backfills(relation) VALUES('discovery_events') ON CONFLICT DO NOTHING;
CREATE OR REPLACE FUNCTION public.reject_unprepared_partition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF current_user<>TG_ARGV[0] THEN
  RAISE EXCEPTION 'storage partition is not prepared' USING ERRCODE='55000',CONSTRAINT='milvago_partition_ready';
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $guard$;
REVOKE ALL ON FUNCTION public.reject_unprepared_partition() FROM PUBLIC,`+role+`;`); err != nil {
		return err
	}
	partitioned, err := temporalIsPartitioned(ctx, tx)
	if err != nil || partitioned {
		return err
	}
	var owner string
	if err = tx.QueryRow(ctx, `SELECT current_user`).Scan(&owner); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `REVOKE ALL ON public.discovery_events FROM PUBLIC,`+role+`;
CREATE OR REPLACE TRIGGER temporal_copy_fence BEFORE INSERT OR UPDATE OR DELETE ON public.discovery_events FOR EACH ROW EXECUTE FUNCTION public.reject_unprepared_partition(`+quoteLiteral(owner)+`)`)
	return err
}

func resumeTemporalStorage(ctx context.Context, pool *pgxpool.Pool, role string, pastDays int) error {
	if pastDays < 1 || pastDays > maxDataRetentionDays {
		return errors.New("invalid partition bootstrap horizon")
	}
	// Reports arrive within 48 hours and their DNS evidence can be one hour
	// older. Three previous UTC days cover new writes; the copy below creates
	// the additional days actually needed by retained historical rows.
	pastDays = min(pastDays, 3)
	if err := prepareTemporalCopy(ctx, pool, role); err != nil {
		return err
	}
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	now = now.UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	for offset := -pastDays; offset <= 7; offset++ {
		if err := prepareTemporalDay(ctx, pool, day.AddDate(0, 0, offset)); err != nil {
			return err
		}
	}
	for {
		done, err := temporalCopyBatch(ctx, pool, 500)
		if err != nil {
			return err
		}
		if done {
			break
		}
	}
	if err := analyzeCopiedTemporalStorage(ctx, pool); err != nil {
		return err
	}
	return cutoverTemporalStorage(ctx, pool, role)
}

func temporalTx(ctx context.Context, pool *pgxpool.Pool) (pgx.Tx, error) {
	tx, err := beginDatabaseTx(ctx, pool)
	if err != nil {
		return nil, err
	}
	if err = boundStorageTransaction(ctx, tx); err != nil {
		tx.Rollback(ctx)
		return nil, err
	}
	// Keep storage DDL independent from the long-lived runtime maintenance
	// lease (726403211), so a retention backlog cannot starve future partitions.
	if _, err = tx.Exec(ctx, `SET LOCAL timezone='UTC'; SELECT pg_advisory_xact_lock(726403212)`); err != nil {
		tx.Rollback(ctx)
		return nil, err
	}
	return tx, nil
}

func temporalIsPartitioned(ctx context.Context, tx pgx.Tx) (bool, error) {
	var partitioned bool
	err := tx.QueryRow(ctx, `SELECT relkind='p' FROM pg_class WHERE oid='public.discovery_events'::regclass`).Scan(&partitioned)
	return partitioned, err
}

func prepareTemporalCopy(ctx context.Context, pool *pgxpool.Pool, role string) error {
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	partitioned, err := temporalIsPartitioned(ctx, tx)
	if err != nil {
		return err
	}
	if partitioned {
		return tx.Commit(ctx)
	}
	var staged bool
	if err = tx.QueryRow(ctx, `SELECT to_regclass('milvago_storage.discovery_events') IS NOT NULL`).Scan(&staged); err != nil {
		return err
	}
	if !staged {
		if _, err = tx.Exec(ctx, `CREATE TABLE milvago_storage.discovery_events
 (LIKE public.discovery_events INCLUDING DEFAULTS INCLUDING CONSTRAINTS INCLUDING STORAGE)
 PARTITION BY RANGE(occurred_at);
ALTER TABLE milvago_storage.discovery_events ADD PRIMARY KEY(organization_id,id,occurred_at);
ALTER TABLE milvago_storage.discovery_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE milvago_storage.discovery_events FORCE ROW LEVEL SECURITY;
REVOKE ALL ON milvago_storage.discovery_events FROM PUBLIC,`+role); err != nil {
			return err
		}
		if err = copyTemporalDefinitions(ctx, tx); err != nil {
			return err
		}
	}
	// The offline upgrade fails closed even if an old API process was left
	// running. Never expose a partially copied table as a successful empty list.
	if _, err = tx.Exec(ctx, `REVOKE ALL ON public.discovery_events FROM PUBLIC,`+role); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func copyTemporalDefinitions(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT 'ALTER TABLE milvago_storage.discovery_events ADD CONSTRAINT '||quote_ident(conname)||' '||pg_get_constraintdef(oid)
 FROM pg_constraint WHERE conrelid='public.discovery_events'::regclass AND contype='f'
 UNION ALL
 SELECT 'CREATE INDEX '||quote_ident(c.relname)||' ON milvago_storage.discovery_events '||substring(pg_get_indexdef(i.indexrelid) FROM 'USING .*')
 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid WHERE i.indrelid='public.discovery_events'::regclass AND NOT i.indisunique
 UNION ALL
 SELECT 'CREATE POLICY '||quote_ident(policyname)||' ON milvago_storage.discovery_events AS '||permissive||' FOR '||cmd||' TO '||
 (SELECT string_agg(quote_ident(r),',') FROM unnest(roles)r)||
 CASE WHEN qual IS NULL THEN '' ELSE ' USING ('||qual||')' END||
 CASE WHEN with_check IS NULL THEN '' ELSE ' WITH CHECK ('||with_check||')' END
 FROM pg_policies WHERE schemaname='public' AND tablename='discovery_events'`)
	if err != nil {
		return err
	}
	statements, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	var unsupported bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_index WHERE indrelid='public.discovery_events'::regclass AND indisunique AND NOT indisprimary)
 OR EXISTS(SELECT 1 FROM pg_constraint WHERE confrelid='public.discovery_events'::regclass)
 OR EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='public.discovery_events'::regclass AND (attgenerated<>'' OR attidentity<>''))
 OR EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.discovery_events'::regclass AND NOT tgisinternal AND tgname NOT IN ('business_fact_expiry','temporal_copy_fence'))`).Scan(&unsupported); err != nil {
		return err
	}
	if unsupported {
		return errors.New("discovery history has an unsupported generated column, unique index, trigger or incoming foreign key")
	}
	for _, statement := range statements {
		if _, err = tx.Exec(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

func prepareTemporalDay(ctx context.Context, pool *pgxpool.Pool, day time.Time) error {
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	partitioned, err := temporalIsPartitioned(ctx, tx)
	if err != nil {
		return err
	}
	parent := "milvago_storage.discovery_events"
	if partitioned {
		parent = "public.discovery_events"
	}
	if err = createTemporalDay(ctx, tx, parent, day); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func createTemporalDay(ctx context.Context, tx pgx.Tx, parent string, day time.Time) error {
	return createStorageDay(ctx, tx, parent, "occurred_at", day)
}

func createStorageDay(ctx context.Context, tx pgx.Tx, parent, timeColumn string, day time.Time) error {
	if parent == "public.audit" || parent == "milvago_storage.audit" {
		if timeColumn != "occurred_at" {
			return errors.New("invalid audit partition key")
		}
		return createAuditMonth(ctx, tx, parent, day)
	}
	var table string
	switch parent {
	case "public.discovery_events", "milvago_storage.discovery_events":
		table = "discovery_events"
	case "public.discovery_observations":
		table = "discovery_observations"
	case "public.shadow_events", "milvago_storage.shadow_events":
		table = "shadow_events"
	case "public.shadow_content", "milvago_storage.shadow_content":
		table = "shadow_content"
	case "public.detector_health", "milvago_storage.detector_health":
		table = "detector_health"
	case "public.detector_candidate_observations", "milvago_storage.detector_candidate_observations":
		table = "detector_candidate_observations"
	case "public.events", "milvago_storage.events":
		table = "events"
	case "public.dlp_decisions", "milvago_storage.dlp_decisions":
		table = "dlp_decisions"
	default:
		return errors.New("invalid storage parent")
	}
	expectedTime := "occurred_at"
	if table == "shadow_content" {
		expectedTime = "event_occurred_at"
	}
	if table == "detector_health" || table == "detector_candidate_observations" {
		expectedTime = "received_at"
	}
	if timeColumn != expectedTime {
		return errors.New("invalid storage partition key")
	}
	day = day.UTC()
	start := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.UTC)
	name := table + "_d" + start.Format("20060102")
	qualified := pgx.Identifier{"milvago_storage", name}.Sanitize()
	var attached bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=to_regclass($1) AND inhparent=to_regclass($2))`, "milvago_storage."+name, parent).Scan(&attached); err != nil {
		return err
	}
	if !attached {
		if _, err := tx.Exec(ctx, `CREATE TABLE `+qualified+` PARTITION OF `+parent+` FOR VALUES FROM ('`+start.Format(time.RFC3339)+`') TO ('`+start.AddDate(0, 0, 1).Format(time.RFC3339)+`'); ALTER TABLE `+qualified+` ENABLE ROW LEVEL SECURITY; ALTER TABLE `+qualified+` FORCE ROW LEVEL SECURITY; REVOKE ALL ON `+qualified+` FROM PUBLIC`); err != nil {
			return err
		}
		if table == "shadow_events" || table == "detector_health" || table == "detector_candidate_observations" || table == "events" || table == "dlp_decisions" {
			if err := initializeFactLeafVacuum(ctx, tx, qualified, table); err != nil {
				return err
			}
		}
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT pg_get_expr(c.relpartbound,c.oid)=$2 AND c.relrowsecurity AND c.relforcerowsecurity
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid=to_regclass($3))
 AND NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=c.oid)
 FROM pg_class c WHERE c.oid=to_regclass($1)`, "milvago_storage."+name,
		fmt.Sprintf("FOR VALUES FROM ('%s') TO ('%s')", start.Format("2006-01-02 15:04:05-07"), start.AddDate(0, 0, 1).Format("2006-01-02 15:04:05-07")), parent).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("daily partition has an incompatible bound")
	}
	return nil
}

func initializeFactLeafVacuum(ctx context.Context, tx pgx.Tx, qualified, table string) error {
	// Preserve the installation's explicit flat-table or existing-leaf choices.
	// Partitioned parents cannot carry autovacuum reloptions themselves.
	var options []string
	if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT c.reloptions FROM pg_class c WHERE c.oid=to_regclass($2) AND c.relkind='r'),
 (SELECT c.reloptions FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid WHERE i.inhparent IN (to_regclass($2),to_regclass($3)) AND c.oid<>to_regclass($1) AND c.relname<>$4 ORDER BY c.relname LIMIT 1),ARRAY[]::text[])`, qualified, "public."+table, "milvago_storage."+table, table+"_overflow").Scan(&options); err != nil {
		return err
	}
	for _, item := range []struct{ name, desired string }{
		{"autovacuum_enabled", "true"},
		{"autovacuum_vacuum_insert_scale_factor", "0.001"},
		{"autovacuum_vacuum_scale_factor", "0.005"},
		{"autovacuum_analyze_scale_factor", "0.005"},
	} {
		value := ""
		for _, option := range options {
			if strings.HasPrefix(option, item.name+"=") {
				value = strings.TrimPrefix(option, item.name+"=")
			}
		}
		if value == "" {
			if item.name == "autovacuum_enabled" {
				continue
			}
			if err := tx.QueryRow(ctx, `SELECT least(current_setting($1)::numeric,$2::numeric)::text`, item.name, item.desired).Scan(&value); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `ALTER TABLE `+qualified+` SET (`+pgx.Identifier{item.name}.Sanitize()+`=`+quoteLiteral(value)+`)`); err != nil {
			return err
		}
	}
	return nil
}

func temporalCopyBatch(ctx context.Context, pool *pgxpool.Pool, limit int) (bool, error) {
	if limit < 1 || limit > 500 {
		return false, errors.New("invalid temporal copy batch size")
	}
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	partitioned, err := temporalIsPartitioned(ctx, tx)
	if err != nil {
		return false, err
	}
	if partitioned {
		return true, tx.Commit(ctx)
	}
	var org, event string
	var cursor bool
	if err = tx.QueryRow(ctx, `SELECT organization_id::text,event_id::text,cursor_set FROM milvago_storage.temporal_backfills WHERE relation='discovery_events' FOR UPDATE`).Scan(&org, &event, &cursor); err != nil {
		return false, err
	}
	var next string
	if err = tx.QueryRow(ctx, `SELECT coalesce((SELECT id::text FROM public.organizations WHERE id>=$1::uuid ORDER BY id LIMIT 1),'')`, org).Scan(&next); err != nil {
		return false, err
	}
	if next == "" {
		if _, err = tx.Exec(ctx, `UPDATE milvago_storage.temporal_backfills SET copy_complete=true WHERE relation='discovery_events'`); err != nil {
			return false, err
		}
		return true, tx.Commit(ctx)
	}
	if next != org {
		org, event, cursor = next, "00000000-0000-0000-0000-000000000000", false
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, org); err != nil {
		return false, err
	}
	where := "organization_id=$1"
	if cursor {
		where += " AND id>$2::uuid"
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT date_trunc('day',occurred_at) FROM (SELECT occurred_at FROM public.discovery_events WHERE `+where+` AND $2::uuid IS NOT NULL ORDER BY id LIMIT $3) b`, org, event, limit)
	if err != nil {
		return false, err
	}
	days, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
	if err != nil {
		return false, err
	}
	for _, day := range days {
		if err = createTemporalDay(ctx, tx, "milvago_storage.discovery_events", day); err != nil {
			return false, err
		}
	}
	var count int
	query := `WITH batch AS MATERIALIZED (SELECT * FROM public.discovery_events WHERE ` + where + ` ORDER BY id LIMIT $3 FOR SHARE),
 written AS (INSERT INTO milvago_storage.discovery_events SELECT * FROM batch ON CONFLICT DO NOTHING RETURNING id)
 SELECT (SELECT count(*) FROM batch),coalesce((SELECT id::text FROM batch ORDER BY id DESC LIMIT 1),$2::text)`
	if err = tx.QueryRow(ctx, query, org, event, limit).Scan(&count, &event); err != nil {
		return false, err
	}
	if count > 0 {
		cursor = true
	}
	done := false
	if count < limit {
		if err = tx.QueryRow(ctx, `SELECT coalesce((SELECT id::text FROM public.organizations WHERE id>$1::uuid ORDER BY id LIMIT 1),'')`, org).Scan(&next); err != nil {
			return false, err
		}
		done = next == ""
		if !done {
			org, event, cursor = next, "00000000-0000-0000-0000-000000000000", false
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE milvago_storage.temporal_backfills SET organization_id=$1,event_id=$2,cursor_set=$3,copied_rows=copied_rows+$4,copy_complete=$5,updated_at=clock_timestamp() WHERE relation='discovery_events'`, org, event, cursor, count, done); err != nil {
		return false, err
	}
	return done, tx.Commit(ctx)
}

func cutoverTemporalStorage(ctx context.Context, pool *pgxpool.Pool, role string) error {
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	partitioned, err := temporalIsPartitioned(ctx, tx)
	if err != nil {
		return err
	}
	if !partitioned {
		var copyComplete bool
		if err = tx.QueryRow(ctx, `SELECT copy_complete FROM milvago_storage.temporal_backfills WHERE relation='discovery_events' FOR UPDATE`).Scan(&copyComplete); err != nil {
			return err
		}
		if !copyComplete {
			return errors.New("temporal copy is incomplete")
		}
		if _, err = tx.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS milvago_legacy;
DO $owner$ BEGIN
 IF (SELECT nspowner<>current_user::regrole FROM pg_namespace WHERE nspname='milvago_legacy') THEN
  RAISE EXCEPTION 'legacy schema must belong to the migration principal';
 END IF;
END $owner$;
REVOKE ALL ON SCHEMA milvago_legacy FROM PUBLIC,`+role+`;
LOCK TABLE public.discovery_events IN ACCESS EXCLUSIVE MODE;
ALTER TABLE public.discovery_events SET SCHEMA milvago_legacy;
ALTER TABLE milvago_storage.discovery_events SET SCHEMA public;
DROP TABLE milvago_legacy.discovery_events;
CREATE TABLE milvago_storage.discovery_events_overflow PARTITION OF public.discovery_events DEFAULT;
ALTER TABLE milvago_storage.discovery_events_overflow ENABLE ROW LEVEL SECURITY;
ALTER TABLE milvago_storage.discovery_events_overflow FORCE ROW LEVEL SECURITY;
REVOKE ALL ON milvago_storage.discovery_events_overflow FROM PUBLIC;`); err != nil {
			return err
		}
		var owner string
		if err = tx.QueryRow(ctx, `SELECT current_user`).Scan(&owner); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `CREATE TRIGGER reject_unprepared_partition BEFORE INSERT OR UPDATE ON milvago_storage.discovery_events_overflow FOR EACH ROW EXECUTE FUNCTION public.reject_unprepared_partition(`+quoteLiteral(owner)+`);
CREATE TRIGGER business_fact_expiry BEFORE INSERT ON public.discovery_events FOR EACH ROW EXECUTE FUNCTION public.business_fact_expiry('occurred_at')`); err != nil {
			return err
		}
	}
	if err = validateTemporalParent(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE milvago_storage.temporal_backfills SET complete=true,updated_at=clock_timestamp() WHERE relation='discovery_events'; GRANT SELECT,INSERT,UPDATE,DELETE ON public.discovery_events TO `+role); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func quoteLiteral(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func validateTemporalParent(ctx context.Context, tx pgx.Tx) error {
	var key string
	var safe bool
	if err := tx.QueryRow(ctx, `SELECT pg_get_partkeydef(c.oid),c.relrowsecurity AND c.relforcerowsecurity
 AND c.relowner=current_user::regrole
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='p'
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','id','occurred_at'])
 FROM pg_class c WHERE c.oid='public.discovery_events'::regclass`).Scan(&key, &safe); err != nil {
		return err
	}
	if strings.TrimSpace(key) != "RANGE (occurred_at)" || !safe {
		return errors.New("discovery history has an incompatible partition key")
	}
	return nil
}
