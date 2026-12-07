package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type factStorageSpec struct {
	table, key, at, detail string
}

func (s factStorageSpec) columns() []string {
	if s.table == "audit" || s.table == "dlp_decisions" {
		return []string{"organization_id", s.key, s.at}
	}
	columns := []string{"organization_id", "device_id", s.key}
	if s.detail != "" {
		columns = append(columns, s.detail)
	}
	return append(columns, s.at)
}

func factStorageTable(table string) (factStorageSpec, error) {
	switch table {
	case "shadow_events":
		return factStorageSpec{table: table, key: "id", at: "occurred_at"}, nil
	case "shadow_content":
		return factStorageSpec{table: table, key: "event_id", at: "event_occurred_at"}, nil
	case "detector_health":
		return factStorageSpec{table: table, key: "id", at: "received_at"}, nil
	case "detector_candidate_observations":
		return factStorageSpec{table: table, key: "report_id", at: "received_at", detail: "domain"}, nil
	case "events":
		return factStorageSpec{table: table, key: "id", at: "occurred_at"}, nil
	case "audit":
		return factStorageSpec{table: table, key: "id", at: "occurred_at"}, nil
	case "dlp_decisions":
		return factStorageSpec{table: table, key: "id", at: "occurred_at"}, nil
	default:
		return factStorageSpec{}, errors.New("invalid fact storage relation")
	}
}

func initializeFactStorageGroup(ctx context.Context, tx pgx.Tx, role string) error {
	if err := initializeBoundedReadMigration(ctx, tx, `ALTER TABLE milvago_storage.temporal_backfills ADD COLUMN IF NOT EXISTS device_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000';
ALTER TABLE milvago_storage.temporal_backfills ADD COLUMN IF NOT EXISTS detail_key text NOT NULL DEFAULT '';
ALTER TABLE milvago_storage.temporal_backfills DROP CONSTRAINT IF EXISTS temporal_backfills_relation_check;
ALTER TABLE milvago_storage.temporal_backfills ADD CONSTRAINT temporal_backfills_relation_check CHECK(relation IN ('discovery_events','shadow_events','shadow_content','detector_health','detector_candidate_observations','events','audit','dlp_decisions'));
INSERT INTO milvago_storage.temporal_backfills(relation) VALUES('shadow_events'),('shadow_content') ON CONFLICT DO NOTHING;
CREATE OR REPLACE FUNCTION public.milvago_fact_storage_ready() RETURNS boolean
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $ready$
 SELECT (SELECT count(*)=2 FROM milvago_storage.temporal_backfills WHERE relation IN ('shadow_events','shadow_content') AND complete)
 AND (SELECT count(*)=2 FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid WHERE
 (i.inhparent=to_regclass('public.shadow_events') AND c.relname='shadow_events_d'||to_char(now() AT TIME ZONE 'UTC','YYYYMMDD'))
 OR (i.inhparent=to_regclass('public.shadow_content') AND c.relname='shadow_content_d'||to_char(now() AT TIME ZONE 'UTC','YYYYMMDD')))
$ready$;
REVOKE ALL ON FUNCTION public.milvago_fact_storage_ready() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.milvago_fact_storage_ready() TO `+role); err != nil {
		return err
	}
	partitioned, err := factGroupPartitioned(ctx, tx)
	if err != nil || partitioned {
		return err
	}
	var owner string
	if err = tx.QueryRow(ctx, `SELECT current_user`).Scan(&owner); err != nil {
		return err
	}
	for _, table := range []string{"shadow_events", "shadow_content", "dlp_decisions"} {
		qualified := pgx.Identifier{"public", table}.Sanitize()
		if _, err = tx.Exec(ctx, `REVOKE ALL ON `+qualified+` FROM PUBLIC,`+role+`; CREATE OR REPLACE TRIGGER temporal_copy_fence BEFORE INSERT OR UPDATE OR DELETE ON `+qualified+` FOR EACH ROW EXECUTE FUNCTION public.reject_unprepared_partition(`+quoteLiteral(owner)+`)`); err != nil {
			return err
		}
	}
	return nil
}

func factGroupPartitioned(ctx context.Context, tx pgx.Tx) (bool, error) {
	var events, content bool
	if err := tx.QueryRow(ctx, `SELECT (SELECT relkind='p' FROM pg_class WHERE oid='public.shadow_events'::regclass),(SELECT relkind='p' FROM pg_class WHERE oid='public.shadow_content'::regclass)`).Scan(&events, &content); err != nil {
		return false, err
	}
	if events != content {
		return false, errors.New("fact storage group has an inconsistent cutover")
	}
	return events, nil
}

func storageRelationPartitioned(ctx context.Context, tx pgx.Tx, table string) (bool, error) {
	if _, err := factStorageTable(table); err != nil {
		return false, err
	}
	var partitioned bool
	err := tx.QueryRow(ctx, `SELECT relkind='p' FROM pg_class WHERE oid=to_regclass($1)`, "public."+table).Scan(&partitioned)
	return partitioned, err
}

func resumeFactStorageGroup(ctx context.Context, pool *pgxpool.Pool, role string, pastDays int) error {
	if pastDays < 1 || pastDays > maxDataRetentionDays {
		return errors.New("invalid fact partition horizon")
	}
	for _, table := range []string{"shadow_events", "shadow_content"} {
		if err := prepareFactStorageCopy(ctx, pool, table, role); err != nil {
			return err
		}
		var now time.Time
		if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		now = now.UTC()
		day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		for offset := -pastDays; offset <= 7; offset++ {
			if err := prepareFactStorageDay(ctx, pool, table, day.AddDate(0, 0, offset)); err != nil {
				return err
			}
		}
		for {
			done, err := factStorageCopyBatch(ctx, pool, table, 500)
			if err != nil {
				return err
			}
			if done {
				break
			}
		}
	}
	return cutoverFactStorageGroup(ctx, pool, role)
}

func prepareFactStorageCopy(ctx context.Context, pool *pgxpool.Pool, table, role string) error {
	spec, err := factStorageTable(table)
	if err != nil {
		return err
	}
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	partitioned, err := storageRelationPartitioned(ctx, tx, table)
	if err == nil && table == "dlp_decisions" {
		if err = initializeDLPEventLinks(ctx, tx, role); err != nil {
			return err
		}
		if partitioned {
			if err = validateDLPEventLinkReference(ctx, tx, "public"); err != nil {
				return err
			}
		}
	}
	if err != nil || partitioned {
		if err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	var staged bool
	if err = tx.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, "milvago_storage."+table).Scan(&staged); err != nil {
		return err
	}
	if !staged {
		qualified := pgx.Identifier{"milvago_storage", table}.Sanitize()
		columns := spec.columns()
		for i, column := range columns {
			columns[i] = pgx.Identifier{column}.Sanitize()
		}
		if _, err = tx.Exec(ctx, `CREATE TABLE `+qualified+` (LIKE public.`+pgx.Identifier{table}.Sanitize()+` INCLUDING DEFAULTS INCLUDING CONSTRAINTS INCLUDING STORAGE) PARTITION BY RANGE(`+pgx.Identifier{spec.at}.Sanitize()+`);
ALTER TABLE `+qualified+` ADD PRIMARY KEY(`+strings.Join(columns, ",")+`);
ALTER TABLE `+qualified+` ENABLE ROW LEVEL SECURITY; ALTER TABLE `+qualified+` FORCE ROW LEVEL SECURITY;
REVOKE ALL ON `+qualified+` FROM PUBLIC,`+role); err != nil {
			return err
		}
		if table == "shadow_content" {
			if _, err = tx.Exec(ctx, `ALTER TABLE milvago_storage.shadow_content ALTER COLUMN event_occurred_at SET NOT NULL; ALTER TABLE milvago_storage.shadow_content ALTER COLUMN encrypted SET STATISTICS 0`); err != nil {
				return err
			}
		}
		if table == "dlp_decisions" {
			if _, err = tx.Exec(ctx, `ALTER TABLE milvago_storage.dlp_decisions ALTER COLUMN event_occurred_at SET NOT NULL`); err != nil {
				return err
			}
		}
		if err = copyFactStorageDefinitions(ctx, tx, spec); err != nil {
			return err
		}
	}
	if table == "dlp_decisions" {
		if err = installDLPEventLinkTriggers(ctx, tx, "milvago_storage"); err != nil {
			return err
		}
		if err = validateDLPEventLinkReference(ctx, tx, "milvago_storage"); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func copyFactStorageDefinitions(ctx context.Context, tx pgx.Tx, spec factStorageSpec) error {
	parent := "public." + spec.table
	staged := pgx.Identifier{"milvago_storage", spec.table}.Sanitize()
	var unsupported bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass($1) AND (attgenerated<>'' OR attidentity<>''))
 OR EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=to_regclass($1) AND NOT tgisinternal AND tgname NOT IN ('register_shadow_event','bind_event_fact_time','temporal_copy_fence','project_detector_candidates','detector_health_window_times','business_fact_expiry','register_retained_ingest','audit_append_only','register_audit_fact','register_dlp_decision'))`, parent).Scan(&unsupported); err != nil {
		return err
	}
	if unsupported {
		return errors.New("fact storage has an unsupported unique index, generated column or trigger")
	}
	type uniqueDefinition struct {
		Valid   bool
		Columns []string
	}
	indexRows, err := tx.Query(ctx, `SELECT i.indisvalid AND i.indpred IS NULL AND i.indexprs IS NULL AND i.indnkeyatts=i.indnatts AND NOT i.indnullsnotdistinct,
 ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=p.attnum ORDER BY p.n)
 FROM pg_index i WHERE i.indrelid=to_regclass($1) AND i.indisunique AND NOT i.indisprimary`, parent)
	if err != nil {
		return err
	}
	indexes, err := pgx.CollectRows(indexRows, pgx.RowToStructByPos[uniqueDefinition])
	if err != nil {
		return err
	}
	for _, index := range indexes {
		if !index.Valid || !(slices.Equal(index.Columns, spec.columns()) || (spec.table == "audit" && slices.Equal(index.Columns, []string{"organization_id", "id"})) || (spec.table == "dlp_decisions" && slices.Equal(index.Columns, []string{"organization_id", "device_id", "event_id", "policy_fingerprint"}))) {
			return errors.New("fact storage has an unsupported unique index")
		}
	}
	type constraint struct {
		Name, Definition, Referenced string
		Columns                      []string
		ReferencedColumns            []string
		DeleteAction                 string
	}
	rows, err := tx.Query(ctx, `SELECT k.conname,pg_get_constraintdef(k.oid),k.confrelid::regclass::text,
 ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=p.attnum ORDER BY p.n),
 ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n),k.confdeltype::text
 FROM pg_constraint k WHERE k.conrelid=to_regclass($1) AND k.contype='f' AND k.conparentid=0`, parent)
	if err != nil {
		return err
	}
	constraints, err := pgx.CollectRows(rows, pgx.RowToStructByPos[constraint])
	if err != nil {
		return err
	}
	for _, constraint := range constraints {
		definition := constraint.Definition
		if spec.table == "dlp_decisions" && (constraint.Referenced == "shadow_events" || constraint.Referenced == "public.shadow_events") {
			if constraint.DeleteAction != "c" || strings.Join(constraint.Columns, ",") != "organization_id,device_id,event_id,event_occurred_at" || strings.Join(constraint.ReferencedColumns, ",") != "organization_id,device_id,id,occurred_at" {
				return errors.New("incompatible DLP source event reference")
			}
			definition = `FOREIGN KEY(organization_id,device_id,event_id,event_occurred_at,id,occurred_at) REFERENCES public.dlp_event_links(organization_id,device_id,event_id,event_occurred_at,id,occurred_at) ON DELETE CASCADE`
		}
		if spec.table == "shadow_content" && (constraint.Referenced == "shadow_events" || constraint.Referenced == "public.shadow_events") {
			if constraint.DeleteAction != "c" || (strings.Join(constraint.ReferencedColumns, ",") != "organization_id,device_id,id" && strings.Join(constraint.ReferencedColumns, ",") != "organization_id,device_id,id,occurred_at") {
				return errors.New("incompatible content event reference")
			}
			switch strings.Join(constraint.Columns, ",") {
			case "organization_id,device_id,event_id":
				continue
			case "organization_id,device_id,event_id,event_occurred_at":
				definition = `FOREIGN KEY(organization_id,device_id,event_id,event_occurred_at) REFERENCES milvago_storage.shadow_events(organization_id,device_id,id,occurred_at) ON DELETE CASCADE`
			default:
				return errors.New("unsupported content reference to event storage")
			}
		}
		if spec.table == "detector_candidate_observations" && (constraint.Referenced == "detector_health" || constraint.Referenced == "public.detector_health") {
			if constraint.DeleteAction != "c" || (strings.Join(constraint.ReferencedColumns, ",") != "organization_id,device_id,id" && strings.Join(constraint.ReferencedColumns, ",") != "organization_id,device_id,id,received_at") {
				return errors.New("incompatible candidate health reference")
			}
			switch strings.Join(constraint.Columns, ",") {
			case "organization_id,device_id,report_id", "organization_id,device_id,report_id,received_at":
				definition = `FOREIGN KEY(organization_id,device_id,report_id,received_at) REFERENCES milvago_storage.detector_health(organization_id,device_id,id,received_at) ON DELETE CASCADE`
			default:
				return errors.New("unsupported candidate projection reference")
			}
		}
		if _, err = tx.Exec(ctx, `ALTER TABLE `+staged+` ADD CONSTRAINT `+pgx.Identifier{constraint.Name}.Sanitize()+` `+definition); err != nil {
			return err
		}
	}
	rows, err = tx.Query(ctx, `SELECT 'CREATE INDEX '||quote_ident(c.relname)||' ON '||$2||' '||substring(pg_get_indexdef(i.indexrelid) FROM 'USING .*')
 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid WHERE i.indrelid=to_regclass($1) AND NOT i.indisunique AND c.relname NOT IN ('shadow_content_time_backfill','dlp_decisions_time_backfill')
 UNION ALL
 SELECT 'CREATE POLICY '||quote_ident(policyname)||' ON '||$2||' AS '||permissive||' FOR '||cmd||' TO '||
 (SELECT string_agg(quote_ident(r),',') FROM unnest(roles)r)||CASE WHEN qual IS NULL THEN '' ELSE ' USING ('||qual||')' END||CASE WHEN with_check IS NULL THEN '' ELSE ' WITH CHECK ('||with_check||')' END
 FROM pg_policies WHERE schemaname='public' AND tablename=$3`, parent, staged, spec.table)
	if err != nil {
		return err
	}
	statements, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, statement := range statements {
		if _, err = tx.Exec(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

func prepareFactStorageDay(ctx context.Context, pool *pgxpool.Pool, table string, day time.Time) error {
	spec, err := factStorageTable(table)
	if err != nil {
		return err
	}
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	partitioned, err := storageRelationPartitioned(ctx, tx, table)
	if err != nil {
		return err
	}
	schema := "milvago_storage"
	if partitioned {
		schema = "public"
	}
	if err = createStorageDay(ctx, tx, schema+"."+spec.table, spec.at, day); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func factStorageCopyBatch(ctx context.Context, pool *pgxpool.Pool, table string, limit int) (bool, error) {
	spec, err := factStorageTable(table)
	if err != nil || limit < 1 || limit > 500 {
		return false, errors.New("invalid fact copy batch")
	}
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	partitioned, err := storageRelationPartitioned(ctx, tx, table)
	if err != nil {
		return false, err
	}
	if partitioned {
		return true, tx.Commit(ctx)
	}
	var org, device, event, detail string
	var cursor, complete bool
	if err = tx.QueryRow(ctx, `SELECT organization_id::text,device_id::text,event_id::text,detail_key,cursor_set,copy_complete FROM milvago_storage.temporal_backfills WHERE relation=$1 FOR UPDATE`, table).Scan(&org, &device, &event, &detail, &cursor, &complete); err != nil {
		return false, err
	}
	if complete {
		return true, tx.Commit(ctx)
	}
	var next string
	if err = tx.QueryRow(ctx, `SELECT coalesce((SELECT id::text FROM public.organizations WHERE id>=$1::uuid ORDER BY id LIMIT 1),'')`, org).Scan(&next); err != nil {
		return false, err
	}
	if next == "" {
		if _, err = tx.Exec(ctx, `UPDATE milvago_storage.temporal_backfills SET copy_complete=true WHERE relation=$1`, table); err != nil {
			return false, err
		}
		return true, tx.Commit(ctx)
	}
	if next != org {
		org, device, event, cursor = next, "00000000-0000-0000-0000-000000000000", "00000000-0000-0000-0000-000000000000", false
		detail = ""
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, org); err != nil {
		return false, err
	}
	key, at := pgx.Identifier{spec.key}.Sanitize(), pgx.Identifier{spec.at}.Sanitize()
	where := `organization_id=$1 AND $2::uuid IS NOT NULL AND $3::uuid IS NOT NULL AND $5::text IS NOT NULL`
	orderColumns := `device_id,` + key
	lastOrder := `device_id DESC,` + key + ` DESC`
	detailSelect := `$5::text`
	deviceSelect := `coalesce((SELECT device_id::text FROM batch ORDER BY ` + lastOrder + ` LIMIT 1),$2::text)`
	unit := "day"
	if table == "dlp_decisions" {
		orderColumns, lastOrder, deviceSelect = key, key+` DESC`, `$2::text`
	}
	if table == "audit" {
		orderColumns, lastOrder, deviceSelect, unit = key, key+` DESC`, `$2::text`, "month"
	}
	if spec.detail != "" {
		column := pgx.Identifier{spec.detail}.Sanitize()
		orderColumns += `,` + column
		lastOrder += `,` + column + ` DESC`
		detailSelect = `coalesce((SELECT ` + column + ` FROM batch ORDER BY ` + lastOrder + ` LIMIT 1),$5::text)`
	}
	if cursor {
		if table == "audit" || table == "dlp_decisions" {
			where += ` AND ` + key + `>$3::uuid`
		} else if spec.detail != "" {
			where += ` AND (` + orderColumns + `)>($2::uuid,$3::uuid,$5::text)`
		} else {
			where += ` AND (` + orderColumns + `)>($2::uuid,$3::uuid)`
		}
	}
	order := ` ORDER BY ` + orderColumns
	source := pgx.Identifier{"public", table}.Sanitize()
	staged := pgx.Identifier{"milvago_storage", table}.Sanitize()
	rows, err := tx.Query(ctx, `SELECT DISTINCT date_trunc(`+quoteLiteral(unit)+`,`+at+`) FROM (SELECT `+at+` FROM `+source+` WHERE `+where+order+` LIMIT $4)b`, org, device, event, limit, detail)
	if err != nil {
		return false, err
	}
	days, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
	if err != nil {
		return false, err
	}
	for _, day := range days {
		if err = createStorageDay(ctx, tx, "milvago_storage."+table, spec.at, day); err != nil {
			return false, err
		}
	}
	var count int
	query := `WITH batch AS MATERIALIZED (SELECT * FROM ` + source + ` WHERE ` + where + order + ` LIMIT $4 FOR SHARE),
 written AS (INSERT INTO ` + staged + ` SELECT * FROM batch ON CONFLICT DO NOTHING RETURNING ` + key + `)
 SELECT CASE WHEN (SELECT count(*) FROM batch)=(SELECT count(*) FROM written) THEN (SELECT count(*) FROM batch) ELSE -1 END,
 ` + deviceSelect + `,
 coalesce((SELECT ` + key + `::text FROM batch ORDER BY ` + lastOrder + ` LIMIT 1),$3::text),` + detailSelect
	if err = tx.QueryRow(ctx, query, org, device, event, limit, detail).Scan(&count, &device, &event, &detail); err != nil {
		return false, err
	}
	if count < 0 {
		return false, errors.New("fact copy encountered conflicting staged data")
	}
	if count > 0 {
		cursor = true
	}
	if count < limit {
		if err = tx.QueryRow(ctx, `SELECT coalesce((SELECT id::text FROM public.organizations WHERE id>$1::uuid ORDER BY id LIMIT 1),'')`, org).Scan(&next); err != nil {
			return false, err
		}
		complete = next == ""
		if !complete {
			org, device, event, cursor = next, "00000000-0000-0000-0000-000000000000", "00000000-0000-0000-0000-000000000000", false
			detail = ""
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE milvago_storage.temporal_backfills SET organization_id=$2,device_id=$3,event_id=$4,cursor_set=$5,copy_complete=$6,copied_rows=copied_rows+$7,detail_key=$8,updated_at=clock_timestamp() WHERE relation=$1`, table, org, device, event, cursor, complete, count, detail); err != nil {
		return false, err
	}
	return complete, tx.Commit(ctx)
}

func validateFactStorageParent(ctx context.Context, tx pgx.Tx, schema, table string) error {
	spec, err := factStorageTable(table)
	if err != nil || (schema != "public" && schema != "milvago_storage") {
		return errors.New("invalid fact storage parent")
	}
	var key string
	var safe bool
	if err = tx.QueryRow(ctx, `SELECT pg_get_partkeydef(c.oid),c.relrowsecurity AND c.relforcerowsecurity
 AND c.relowner=current_user::regrole
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='p'
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=$2::text[])
 FROM pg_class c WHERE c.oid=to_regclass($1)`, schema+"."+table, spec.columns()).Scan(&key, &safe); err != nil {
		return err
	}
	if strings.TrimSpace(key) != "RANGE ("+spec.at+")" || !safe {
		return fmt.Errorf("%s has an incompatible partition definition", table)
	}
	return nil
}

func cutoverFactStorageGroup(ctx context.Context, pool *pgxpool.Pool, role string) error {
	for _, table := range []string{"shadow_events", "shadow_content"} {
		if err := analyzeCopiedStorageRelation(ctx, pool, table); err != nil {
			return err
		}
	}
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	partitioned, err := factGroupPartitioned(ctx, tx)
	if err != nil {
		return err
	}
	if !partitioned {
		var complete bool
		if err = tx.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(copy_complete) FROM milvago_storage.temporal_backfills WHERE relation IN ('shadow_events','shadow_content')`).Scan(&complete); err != nil {
			return err
		}
		if !complete {
			return errors.New("fact storage copy is incomplete")
		}
		var safeLegacy bool
		if err = tx.QueryRow(ctx, `SELECT nspowner=current_user::regrole FROM pg_namespace WHERE nspname='milvago_legacy'`).Scan(&safeLegacy); err != nil || !safeLegacy {
			return errors.New("legacy storage schema must belong to the migration principal")
		}
		if _, err = tx.Exec(ctx, `REVOKE ALL ON SCHEMA milvago_legacy FROM PUBLIC,`+role); err != nil {
			return err
		}
		for _, table := range []string{"shadow_events", "shadow_content"} {
			if err = validateFactStorageParent(ctx, tx, "milvago_storage", table); err != nil {
				return err
			}
		}
		if _, err = tx.Exec(ctx, `LOCK TABLE public.shadow_events,public.shadow_content,public.dlp_decisions IN ACCESS EXCLUSIVE MODE`); err != nil {
			return err
		}
		// Only these two dependents are part of the reviewed migration group.
		// Unknown references must stop the cutover instead of being cascaded away.
		var unsupported bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f' AND conparentid=0
 AND confrelid IN ('public.shadow_events'::regclass,'public.shadow_content'::regclass)
 AND conrelid NOT IN ('public.shadow_content'::regclass,'public.dlp_decisions'::regclass))
 OR EXISTS(SELECT 1 FROM pg_constraint k WHERE k.contype='f' AND k.conrelid='public.dlp_decisions'::regclass AND k.confrelid='public.shadow_events'::regclass
 AND (k.confdeltype<>'c' OR ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=p.attnum ORDER BY p.n) NOT IN (ARRAY['organization_id','device_id','event_id'],ARRAY['organization_id','device_id','event_id','event_occurred_at'])))`).Scan(&unsupported); err != nil {
			return err
		}
		if unsupported {
			return errors.New("fact storage has an unsupported incoming reference")
		}
		rows, err := tx.Query(ctx, `SELECT conname FROM pg_constraint WHERE conrelid='public.dlp_decisions'::regclass AND confrelid='public.shadow_events'::regclass AND contype='f'`)
		if err != nil {
			return err
		}
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, name := range names {
			if _, err = tx.Exec(ctx, `ALTER TABLE public.dlp_decisions DROP CONSTRAINT `+pgx.Identifier{name}.Sanitize()); err != nil {
				return err
			}
		}
		if _, err = tx.Exec(ctx, `ALTER TABLE public.dlp_decisions ADD CONSTRAINT dlp_decisions_event_time_fk
 FOREIGN KEY(organization_id,device_id,event_id,event_occurred_at) REFERENCES milvago_storage.shadow_events(organization_id,device_id,id,occurred_at) ON DELETE CASCADE NOT VALID;
ALTER TABLE public.shadow_content SET SCHEMA milvago_legacy;
ALTER TABLE public.shadow_events SET SCHEMA milvago_legacy;
ALTER TABLE milvago_storage.shadow_events SET SCHEMA public;
ALTER TABLE milvago_storage.shadow_content SET SCHEMA public;`); err != nil {
			return err
		}
		if err = initializeEventIdentityRetention(ctx, tx, role); err != nil {
			return err
		}
		if err = initializeEventRegistry(ctx, tx, role); err != nil {
			return err
		}
		if err = initializeEventFactTime(ctx, tx, role); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `DROP TABLE milvago_legacy.shadow_content; DROP TABLE milvago_legacy.shadow_events;`); err != nil {
			return err
		}
		var dlpReady bool
		if err = tx.QueryRow(ctx, `SELECT coalesce((SELECT complete FROM milvago_storage.temporal_backfills WHERE relation='dlp_decisions'),true)`).Scan(&dlpReady); err != nil {
			return err
		}
		if dlpReady {
			if _, err = tx.Exec(ctx, `DROP TRIGGER temporal_copy_fence ON public.dlp_decisions`); err != nil {
				return err
			}
		}
		var owner string
		if err = tx.QueryRow(ctx, `SELECT current_user`).Scan(&owner); err != nil {
			return err
		}
		for _, table := range []string{"shadow_events", "shadow_content"} {
			overflow := pgx.Identifier{"milvago_storage", table + "_overflow"}.Sanitize()
			if _, err = tx.Exec(ctx, `CREATE TABLE `+overflow+` PARTITION OF public.`+pgx.Identifier{table}.Sanitize()+` DEFAULT;
ALTER TABLE `+overflow+` ENABLE ROW LEVEL SECURITY; ALTER TABLE `+overflow+` FORCE ROW LEVEL SECURITY;
REVOKE ALL ON `+overflow+` FROM PUBLIC,`+role+`;
CREATE TRIGGER reject_unprepared_partition BEFORE INSERT OR UPDATE ON `+overflow+` FOR EACH ROW EXECUTE FUNCTION public.reject_unprepared_partition(`+quoteLiteral(owner)+`)`); err != nil {
				return err
			}
		}
	}
	for _, table := range []string{"shadow_events", "shadow_content"} {
		if err = validateFactStorageParent(ctx, tx, "public", table); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON public.shadow_events,public.shadow_content,public.dlp_decisions TO `+role+`;
UPDATE milvago_storage.temporal_backfills SET complete=true,updated_at=clock_timestamp() WHERE relation IN ('shadow_events','shadow_content')`); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
