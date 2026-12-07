package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newConversationChronologyFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// HTTP reads append audits. Use the installed shadow-only topology rather
	// than the kernel fixture, which deliberately enables all seven producers.
	if err := initializeRuntimeReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	p.a.config.ProjectorRole = "milvago_projector"
	config := p.admin.Config().Copy()
	config.ConnConfig.User, config.ConnConfig.Password = "milvago_projector", "fixture-projector"
	config.MaxConns, config.MinConns = 2, 0
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return p, pool
}

func seedChronologyEvent(t *testing.T, p *projectionFixture, at time.Time, number int, kind, correlation, conversation string) string {
	t.Helper()
	prepareFixtureFactDay(t, p.admin, at)
	id := fmt.Sprintf("d7600000-0000-4000-8000-%012d", number)
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector,correlation_id,conversation_id)
 VALUES($1,$2,$3,$4,$5,'chatgpt.com','browser','chrome','observed',1,1,'unknown','conversation',$6,$7)`, p.org, p.device, id, at, kind, correlation, conversation); err != nil {
		t.Fatal(err)
	}
	return id
}

func assertChronologyMatchesSource(t *testing.T, p *projectionFixture, keys []string) map[string]string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	queries := []string{
		conversationKeys(`device_id=$1 AND source='browser' AND tool='chrome' AND provider='chatgpt.com' AND NOT(kind='navigation' AND conversation_id='' AND correlation_id='')`) + `
 SELECT DISTINCT i.initial_key,k.group_key FROM identified i JOIN conversation_keys k ON k.id=i.id AND k.device_id=i.device_id WHERE i.initial_key=ANY($2::text[])`,
		`SELECT initial_key,group_key FROM public.read_conversation_chronology(current_setting('milvago.organization_id')::uuid,$1,'browser','chrome','chatgpt.com',$2)`,
		`SELECT initial_key,group_key FROM public.read_conversation_chronology_bulk(current_setting('milvago.organization_id')::uuid,ARRAY[$1::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],jsonb_build_array(to_jsonb($2::text[])))`,
		`SELECT DISTINCT initial_key,group_key FROM public.read_conversation_chronology_bulk_projection(current_setting('milvago.organization_id')::uuid,ARRAY[$1::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],jsonb_build_array(to_jsonb($2::text[]))) WHERE initial_key=ANY($2::text[])`,
	}
	results := make([]map[string]string, 0, len(queries))
	for _, query := range queries {
		rows, err := tx.Query(ctx, query, p.device, keys)
		if err != nil {
			t.Fatal(err)
		}
		values := map[string]string{}
		for rows.Next() {
			var initial, group string
			if err = rows.Scan(&initial, &group); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			if _, duplicate := values[initial]; duplicate {
				rows.Close()
				t.Fatal("chronology returned a duplicate initial key")
			}
			values[initial] = group
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			t.Fatal(err)
		}
		results = append(results, values)
	}
	for _, got := range results[1:] {
		if !maps.Equal(results[0], got) {
			t.Fatal("private chronology changed the retained-source grouping", results)
		}
	}
	return results[1]
}

func certifyFixtureChronology(t *testing.T, p *projectionFixture) {
	t.Helper()
	certifyFixtureConversationDirectory(t, p)
	// This owner certificate follows publication of every fixture source hour;
	// it does not establish that the production backfill coordinator is complete.
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.readmodel_chronology_coverage(organization_id,covered_from,covered_to)
 VALUES($1,date_trunc('day',statement_timestamp(),'UTC')-1095*interval '24 hours',date_trunc('day',statement_timestamp(),'UTC')+interval '48 hours')
 ON CONFLICT(organization_id) DO UPDATE SET covered_from=excluded.covered_from,covered_to=excluded.covered_to`, p.org); err != nil {
		t.Fatal(err)
	}
}

func TestReadmodelChronologyKeepsOpeningsTiesAndNontransitiveOrphansExact(t *testing.T) {
	p, pool := newConversationChronologyFixture(t)
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-24*time.Hour + 9*time.Hour)
	seedChronologyEvent(t, p, at.Add(-24*time.Hour), 1, "prompt", "synthetic-open-a", "")
	seedChronologyEvent(t, p, at.Add(10*time.Minute), 2, "navigation", "", "synthetic-thread-b")
	id3 := seedChronologyEvent(t, p, at.Add(11*time.Minute), 3, "prompt", "synthetic-link-b", "synthetic-thread-b")
	seedChronologyEvent(t, p, at.Add(12*time.Minute), 4, "response", "synthetic-link-b", "")
	id5 := seedChronologyEvent(t, p, at.Add(20*time.Minute), 5, "prompt", "", "")
	id6 := seedChronologyEvent(t, p, at.Add(21*time.Minute), 6, "prompt", "", "")
	seedChronologyEvent(t, p, at.Add(22*time.Minute), 7, "navigation", "", "synthetic-nav-only")
	seedChronologyEvent(t, p, at.Add(30*time.Minute), 8, "prompt", "", "synthetic-thread-c")
	seedChronologyEvent(t, p, at.Add(40*time.Minute), 9, "prompt", "synthetic-ties-z", "")
	seedChronologyEvent(t, p, at.Add(40*time.Minute), 10, "prompt", "", "synthetic-ties-a")
	seedChronologyEvent(t, p, at.Add(50*time.Minute), 11, "prompt", "", "synthetic-tail")
	seedChronologyEvent(t, p, at.Add(60*time.Minute), 12, "response", "synthetic-link-b", "synthetic-thread-z")
	keys := []string{"corr:synthetic-open-a", "event:" + id5, "event:" + id6, "corr:synthetic-ties-z", "conv:synthetic-thread-b"}
	want := map[string]string{
		keys[0]: "conv:synthetic-thread-b", keys[1]: keys[1], keys[2]: "conv:synthetic-thread-c",
		keys[3]: "conv:synthetic-tail", keys[4]: keys[4],
	}
	if got := assertChronologyMatchesSource(t, p, keys); !maps.Equal(got, want) {
		t.Fatal("source chronology no longer has its declared opening/orphan semantics", got, want)
	}
	// Existing correlation coverage cannot make empty chronology models ready.
	certifyFixtureConversationDirectory(t, p)
	if got := assertChronologyMatchesSource(t, p, keys); !maps.Equal(got, want) {
		t.Fatal("correlation-only coverage certified unpublished chronology", got)
	}
	drainFixtureConversationDirectory(t, p, pool)
	certifyFixtureChronology(t, p)
	if got := assertChronologyMatchesSource(t, p, keys); !maps.Equal(got, want) {
		t.Fatal("published chronology changed canonical grouping", got)
	}
	seedChronologyEvent(t, p, at.Add(45*time.Minute), 13, "prompt", "synthetic-late-orphan", "")
	keys = append(keys, "corr:synthetic-late-orphan")
	var models int16
	if err := p.admin.QueryRow(context.Background(), `SELECT dirty_models FROM readmodel_work WHERE organization_id=$1 AND device_id=$2 AND family='shadow' AND bucket_start=$3`, p.org, p.device, at.Truncate(time.Hour)).Scan(&models); err != nil || models&2 == 0 {
		t.Fatal("an unidentified opening did not invalidate chronology", models, err)
	}
	if got := assertChronologyMatchesSource(t, p, keys); got[keys[len(keys)-1]] != "conv:synthetic-tail" {
		t.Fatal("dirty chronology omitted a committed opening", got)
	}
	drainFixtureConversationDirectory(t, p, pool)
	assertChronologyMatchesSource(t, p, keys)
	// Removing the only message of B also removes B from chronology despite its
	// retained navigation; its correlated response now starts retained Z instead.
	if _, err := p.admin.Exec(context.Background(), `DELETE FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, id3); err != nil {
		t.Fatal(err)
	}
	if got := assertChronologyMatchesSource(t, p, keys); got[keys[0]] != "conv:synthetic-thread-z" {
		t.Fatal("source deletion retained a navigation-only chronological target", got)
	}
	drainFixtureConversationDirectory(t, p, pool)
	assertChronologyMatchesSource(t, p, keys)
}

func TestReadmodelChronologyRefusesMalformedKeysAndExcessAuthority(t *testing.T) {
	p, projector := newConversationChronologyFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	attempts := []struct {
		pool  *pgxpool.Pool
		query string
		args  []any
		code  string
	}{
		{projector, `SELECT * FROM public.read_conversation_chronology($1,$2,'browser','chrome','chatgpt.com',ARRAY['corr:synthetic'])`, []any{p.org, p.device}, "42501"},
		{p.a.db, `SELECT * FROM public.read_conversation_chronology('de000000-0000-4000-8000-000000000099',$1,'browser','chrome','chatgpt.com',ARRAY['corr:synthetic'])`, []any{p.device}, "42501"},
		{p.a.db, `SELECT * FROM public.read_conversation_chronology($1,$2,'browser','chrome','chatgpt.com',array_fill('corr:synthetic'::text,ARRAY[257]))`, []any{p.org, p.device}, "22023"},
		{p.a.db, `SELECT * FROM public.read_conversation_chronology($1,$2,'browser','chrome','chatgpt.com',array_fill('corr:synthetic'::text,ARRAY[1,1]))`, []any{p.org, p.device}, "22023"},
		{p.a.db, `SELECT * FROM public.read_conversation_chronology($1,$2,'browser','chrome','chatgpt.com',array_fill('corr:synthetic'::text,ARRAY[1],ARRAY[0]))`, []any{p.org, p.device}, "22023"},
		{p.a.db, `SELECT * FROM public.read_conversation_chronology($1,$2,'browser','chrome','chatgpt.com',ARRAY[NULL]::text[])`, []any{p.org, p.device}, "22023"},
		{p.a.db, `SELECT * FROM public.read_conversation_chronology($1,$2,'browser','chrome','chatgpt.com',ARRAY[repeat('x',1048577)])`, []any{p.org, p.device}, "22023"},
	}
	for _, attempt := range attempts {
		for _, function := range []string{"read_conversation_chronology", "read_conversation_chronology_members"} {
			tx, err := tenantTx(ctx, attempt.pool, p.org)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, strings.Replace(attempt.query, "read_conversation_chronology(", function+"(", 1), attempt.args...)
			rollbackReadmodelWork(tx)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != attempt.code {
				t.Fatal("chronology accepted malformed keys or excessive authority", function, attempt.code, err)
			}
		}
	}
	for _, principal := range []*pgxpool.Pool{p.a.db, projector} {
		tx, err := tenantTx(ctx, principal, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, `SELECT * FROM public.conversation_chronology_map($1,$2,'browser','chrome','chatgpt.com',ARRAY['conv:synthetic'],true)`, p.org, p.device)
		rollbackReadmodelWork(tx)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatal("a caller bypassed the private chronology entry point", err)
		}
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var count int
	if err = tx.QueryRow(ctx, `SELECT count(*)::integer FROM public.read_conversation_chronology($1,$2,'browser','chrome','chatgpt.com',ARRAY[]::text[])`, p.org, p.device).Scan(&count); err != nil || count != 0 {
		t.Fatal("empty chronology key set did not stay empty", count, err)
	}
}

func TestReadmodelChronologyUpgradeDoesNotTrustCompletedCorrelationOnlyCursor(t *testing.T) {
	p, pool := newConversationChronologyFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(-48 * time.Hour)
	seedChronologyEvent(t, p, day.Add(time.Hour), 1, "prompt", "synthetic-upgrade", "")
	seedChronologyEvent(t, p, day.Add(2*time.Hour), 2, "response", "synthetic-upgrade", "synthetic-retained-thread")
	drainFixtureConversationDirectory(t, p, pool)
	certifyFixtureConversationDirectory(t, p)
	if _, err := p.admin.Exec(ctx, `DELETE FROM readmodel_conversation_starts WHERE organization_id=$1;
 INSERT INTO readmodel_backfills(organization_id,model,day,device_id,cursor_set,completed,enumeration)
 VALUES($1,'conversation_corr_v1',$2,'ffffffff-ffff-ffff-ffff-ffffffffffff',true,true,'device_hours_v1')
 ON CONFLICT(organization_id,model,day) DO UPDATE SET device_id=excluded.device_id,cursor_set=true,completed=true,enumeration='device_hours_v1'`, pgx.QueryExecModeSimpleProtocol, p.org, day); err != nil {
		t.Fatal(err)
	}
	if err := certifyConversationCoverage(ctx, pool, p.org); err != nil {
		t.Fatal(err)
	}
	var certified bool
	if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM readmodel_chronology_coverage WHERE organization_id=$1)`, p.org).Scan(&certified); err != nil || certified {
		t.Fatal("correlation-only history certified missing chronology", certified, err)
	}
	pass, err := conversationBackfillBatch(ctx, pool, p.org, day, 500)
	if err != nil || !pass.Completed || pass.Roots != 1 || pass.Queued != 2 {
		t.Fatal("completed correlation-only cursor skipped the new model's source hours", pass, err)
	}
	var enumeration string
	if err = p.admin.QueryRow(ctx, `SELECT enumeration FROM readmodel_backfills WHERE organization_id=$1 AND model='conversation_corr_v1' AND day=$2`, p.org, day).Scan(&enumeration); err != nil || enumeration != "device_hours_routes_v1" {
		t.Fatal("chronology backfill did not persist its new enumeration", enumeration, err)
	}
	drainFixtureConversationDirectory(t, p, pool)
	var starts int
	if err = p.admin.QueryRow(ctx, `SELECT count(*)::integer FROM readmodel_conversation_starts WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$3`, p.org, day, day.Add(24*time.Hour)).Scan(&starts); err != nil || starts != 2 {
		t.Fatal("upgraded cursor did not rebuild both retained starts", starts, err)
	}
}

func TestReadmodelChronologyCleanScopeAvoidsItsLockedSourceDay(t *testing.T) {
	p, pool := newConversationChronologyFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-48*time.Hour + time.Hour)
	id := seedChronologyEvent(t, p, at, 1, "prompt", "synthetic-locked-opening", "")
	seedChronologyEvent(t, p, at.Add(time.Minute), 2, "response", "", "synthetic-locked-thread")
	drainFixtureConversationDirectory(t, p, pool)
	certifyFixtureChronology(t, p)
	var schema, relation string
	if err := p.admin.QueryRow(ctx, `SELECT n.nspname,c.relname FROM shadow_events e
 JOIN pg_class c ON c.oid=e.tableoid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE e.organization_id=$1 AND e.device_id=$2 AND e.id=$3 AND e.occurred_at=$4`, p.org, p.device, id, at).Scan(&schema, &relation); err != nil {
		t.Fatal(err)
	}
	holder, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `LOCK TABLE ONLY `+pgx.Identifier{schema, relation}.Sanitize()+` IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var ready bool
	if err = tx.QueryRow(ctx, `SELECT public.milvago_conversation_chronology_ready($1,$2,'browser','chrome','chatgpt.com')`, p.org, p.device).Scan(&ready); err != nil || !ready {
		t.Fatal("clean chronology readiness touched its locked source day", ready, err)
	}
	var initial, group string
	if err = tx.QueryRow(ctx, `SELECT * FROM public.milvago_conversation_chronology_keys($1,$2,'browser','chrome','chatgpt.com',ARRAY['corr:synthetic-locked-opening'])`, p.org, p.device).Scan(&initial, &group); err != nil || initial != "corr:synthetic-locked-opening" || group != "conv:synthetic-locked-thread" {
		t.Fatal("clean chronology read its locked source day or changed the grouping", initial, group, err)
	}
	var bulkCount int
	if err = tx.QueryRow(ctx, `SELECT count(*)::integer FROM public.milvago_conversation_chronology_bulk_keys($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'[["corr:synthetic-locked-opening"]]'::jsonb) WHERE request_index=1 AND initial_key='corr:synthetic-locked-opening' AND group_key='conv:synthetic-locked-thread'`, p.org, p.device).Scan(&bulkCount); err != nil || bulkCount != 1 {
		t.Fatal("clean bulk chronology read its locked source day", bulkCount, err)
	}
	if err = tx.QueryRow(ctx, `SELECT count(*)::integer FROM public.milvago_conversation_chronology_bulk_members($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'[["conv:synthetic-locked-thread"]]'::jsonb)`, p.org, p.device).Scan(&bulkCount); err != nil || bulkCount != 2 {
		t.Fatal("clean bulk members read their locked source day", bulkCount, err)
	}
	if err = tx.QueryRow(ctx, `SELECT count(*)::integer FROM public.milvago_conversation_chronology_bulk_projection($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'[["corr:synthetic-locked-opening","conv:synthetic-locked-thread"]]'::jsonb)`, p.org, p.device).Scan(&bulkCount); err != nil || bulkCount != 2 {
		t.Fatal("clean combined chronology read its locked source day or duplicated aliases", bulkCount, err)
	}
	_, err = tx.Exec(ctx, `SELECT id FROM shadow_event_metadata WHERE organization_id=$1 AND device_id=$2 AND occurred_at=$3`, p.org, p.device, at)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatal("negative control did not establish that the source day was locked", err)
	}
}

func TestReadmodelChronologyStorageReadinessRejectsLostRequirements(t *testing.T) {
	for _, mutation := range []string{"rls", "index", "reader", "members", "bulk_corr", "bulk_keys", "bulk_members", "bulk_scopes", "bulk_projection", "bulk_mode"} {
		t.Run(mutation, func(t *testing.T) {
			p, pool := newConversationChronologyFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			assertReady := func(want bool) {
				t.Helper()
				var ready bool
				if err := pool.QueryRow(ctx, `SELECT public.readmodel_projector_ready($1)`, runtimeSchemaVersion).Scan(&ready); err != nil || ready != want {
					t.Fatal("chronology readiness did not reflect its required storage", ready, want, err)
				}
			}
			assertReady(true)
			commands := map[string]string{
				"rls":             `ALTER TABLE public.readmodel_conversation_starts DISABLE ROW LEVEL SECURITY`,
				"index":           `DROP INDEX public.readmodel_conversation_starts_scope`,
				"reader":          `DROP FUNCTION public.read_conversation_chronology(uuid,uuid,text,text,text,text[])`,
				"members":         `DROP FUNCTION public.read_conversation_chronology_members(uuid,uuid,text,text,text,text[])`,
				"bulk_corr":       `DROP FUNCTION public.read_conversation_correlation_bulk(uuid,uuid[],text[],text[],text[],text[])`,
				"bulk_keys":       `DROP FUNCTION public.read_conversation_chronology_bulk(uuid,uuid[],text[],text[],text[],jsonb)`,
				"bulk_members":    `DROP FUNCTION public.read_conversation_chronology_bulk_members(uuid,uuid[],text[],text[],text[],jsonb)`,
				"bulk_scopes":     `DROP FUNCTION public.conversation_projection_scopes(uuid,uuid[],text[],text[],text[])`,
				"bulk_projection": `DROP FUNCTION public.read_conversation_chronology_bulk_projection(uuid,uuid[],text[],text[],text[],jsonb)`,
				"bulk_mode":       `DROP FUNCTION public.conversation_chronology_bulk_map_mode(uuid,uuid[],text[],text[],text[],jsonb,integer)`,
			}
			if _, err := p.admin.Exec(ctx, commands[mutation]); err != nil {
				t.Fatal(err)
			}
			assertReady(false)
			if err := initializeRuntimeReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
				t.Fatal("migration could not restore required chronology storage", err)
			}
			assertReady(true)
		})
	}
}

func TestReadmodelChronologyOptionalConsumerKeepsLegacyFallbackAvailable(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var installed bool
	if err := p.admin.QueryRow(ctx, `SELECT to_regprocedure('public.read_conversation_chronology(uuid,uuid,text,text,text,text[])') IS NOT NULL`).Scan(&installed); err != nil || installed {
		t.Fatal("legacy fallback fixture unexpectedly enabled the optional consumer", installed, err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var ready bool
	if err = tx.QueryRow(ctx, `SELECT public.milvago_conversation_chronology_ready($1,$2,'browser','chrome','chatgpt.com')`, p.org, p.device).Scan(&ready); err != nil || ready {
		t.Fatal("legacy page could not select its source fallback without a consumer", ready, err)
	}
	_, err = tx.Exec(ctx, `SELECT * FROM public.milvago_conversation_chronology_keys($1,$2,'browser','chrome','chatgpt.com',ARRAY['corr:synthetic'])`, p.org, p.device)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55000" {
		t.Fatal("missing chronology silently returned invented grouping", err)
	}
}

func TestReadmodelChronologyAttachmentOnlyOpeningStillSetsChronologicalStart(t *testing.T) {
	p, pool := newConversationChronologyFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-48*time.Hour + time.Hour)
	id := seedChronologyEvent(t, p, at.Add(5*time.Minute), 1, "prompt", "synthetic-file-open", "")
	seedChronologyEvent(t, p, at.Add(25*time.Minute), 2, "prompt", "synthetic-file-open", "")
	seedChronologyEvent(t, p, at.Add(10*time.Minute), 3, "response", "", "synthetic-file-target")
	if _, err := p.admin.Exec(ctx, `UPDATE shadow_events SET characters=0 WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, id); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var excluded int
	if err = tx.QueryRow(ctx, `SELECT count(*)::integer FROM shadow_event_metadata e WHERE e.organization_id=$1 AND e.device_id=$2 AND e.id=$3 AND `+attachmentOnly("e"), p.org, p.device, id).Scan(&excluded); err != nil || excluded != 1 {
		t.Fatal("chronology fixture did not exclude its attachment-only candidate", excluded, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	keys := []string{"corr:synthetic-file-open"}
	if got := assertChronologyMatchesSource(t, p, keys); got[keys[0]] != "conv:synthetic-file-target" {
		t.Fatal("source chronology no longer includes its attachment-only opening", got)
	}
	drainFixtureConversationDirectory(t, p, pool)
	certifyFixtureChronology(t, p)
	if got := assertChronologyMatchesSource(t, p, keys); got[keys[0]] != "conv:synthetic-file-target" {
		t.Fatal("compact chronology discarded an attachment-only opening", got)
	}
}

func TestReadmodelChronologyHTTPKeepsLegacyFiltersCountersAndCursor(t *testing.T) {
	p, pool := newConversationChronologyFixture(t)
	at := time.Now().UTC().Truncate(time.Hour).Add(-2*time.Hour + 5*time.Minute)
	seedChronologyEvent(t, p, at, 1, "prompt", "synthetic-api-open", "")
	seedChronologyEvent(t, p, at.Add(time.Minute), 2, "response", "", "synthetic-api-b")
	seedChronologyEvent(t, p, at.Add(2*time.Minute), 3, "prompt", "", "synthetic-api-c")
	read := func(query url.Values) ([]ConversationView, *int, string) {
		t.Helper()
		response := p.as("owner", "GET", "/api/shadow/conversations?"+query.Encode(), nil)
		requireHTTP(t, response, 200)
		var body struct {
			Items []ConversationView `json:"items"`
			Total *int               `json:"total"`
			Next  string             `json:"next_cursor"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.Items, body.Total, body.Next
	}
	check := func() {
		t.Helper()
		query := url.Values{"provider": {"chatgpt.com"}, "from": {at.Add(-time.Second).Format(time.RFC3339Nano)}, "to": {at.Add(3 * time.Minute).Format(time.RFC3339Nano)}, "limit": {"1"}}
		items, total, next := read(query)
		if len(items) != 1 || total == nil || *total != 2 || next == "" || items[0].Key != "conv:synthetic-api-c" {
			t.Fatal("chronology changed the exact first page", items, total, next)
		}
		query.Set("cursor", next)
		items, total, next = read(query)
		if len(items) != 1 || total != nil || next != "" || items[0].Key != "conv:synthetic-api-b" || items[0].Prompts != 1 || items[0].Responses != 1 {
			t.Fatal("chronology changed cursor grouping or counters", items, total, next)
		}
		query.Del("cursor")
		query.Set("to", at.Add(90*time.Second).Format(time.RFC3339Nano))
		query.Set("kind", "prompt")
		items, total, _ = read(query)
		if len(items) != 1 || total == nil || *total != 1 || items[0].Key != "conv:synthetic-api-b" || items[0].Prompts != 1 || items[0].Responses != 0 {
			t.Fatal("chronology changed pre-group legacy display filters", items, total)
		}
		query.Set("offset", "1")
		items, total, _ = read(query)
		if len(items) != 0 || total == nil || *total != 1 {
			t.Fatal("empty offset page lost its exact chronology count", items, total)
		}
	}
	check()
	drainFixtureConversationDirectory(t, p, pool)
	certifyFixtureChronology(t, p)
	check()
}

func TestReadmodelChronologyStorageKeepsStartsPrivateAndCascadesDevice(t *testing.T) {
	p, projector := newConversationChronologyFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Isolate model cascades from unrelated source facts that restrict deletion.
	if err := p.admin.QueryRow(ctx, `INSERT INTO public.devices(organization_id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,'','test','0.5.0','approved') RETURNING id`, p.org, hash(randomToken())).Scan(&p.device); err != nil {
		t.Fatal(err)
	}

	day := time.Now().UTC().Truncate(time.Hour).Add(-24 * time.Hour)
	if _, err := p.admin.Exec(ctx, `INSERT INTO readmodel_conversation_starts
 (organization_id,device_id,bucket_start,source,tool,provider,initial_key,first_at,has_messages)
 VALUES($1,$2,$3,'browser','chrome','chatgpt.com','corr:synthetic-private-start',$3,true)`, p.org, p.device, day); err != nil {
		t.Fatal(err)
	}
	for _, pool := range []*pgxpool.Pool{p.a.db, projector} {
		for _, table := range []string{"readmodel_conversation_starts", "readmodel_chronology_coverage", "milvago_storage.readmodel_conversation_starts_h00"} {
			_, err := pool.Exec(ctx, `SELECT * FROM `+table)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Fatal("a runtime principal could inspect private chronology", table, err)
			}
		}
	}
	tx, err := tenantTx(ctx, p.admin, "de000000-0000-4000-8000-000000000099")
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var count int
	if err = tx.QueryRow(ctx, `SELECT count(*)::integer FROM readmodel_conversation_starts`).Scan(&count); err != nil || count != 0 {
		t.Fatal("private chronology crossed the caller's tenant", count, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM devices WHERE organization_id=$1 AND id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*)::integer FROM readmodel_conversation_starts WHERE organization_id=$1`, p.org).Scan(&count); err != nil || count != 0 {
		t.Fatal("device deletion retained its private starts", count, err)
	}
}

func TestReadmodelChronologyStorageRefusesIncompatibleIndexAndRevokesColumnGrant(t *testing.T) {
	for _, mutation := range []string{"index", "column"} {
		t.Run(mutation, func(t *testing.T) {
			p, _ := newConversationChronologyFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if mutation == "index" {
				if _, err := p.admin.Exec(ctx, `DROP INDEX public.readmodel_conversation_starts_scope;
 CREATE INDEX readmodel_conversation_starts_scope ON public.readmodel_conversation_starts(organization_id,bucket_start,device_id)`); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := p.admin.Exec(ctx, `GRANT SELECT(first_at) ON public.readmodel_conversation_starts TO `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
					t.Fatal(err)
				}
			}
			tx, err := p.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			err = initializeConversationChronology(ctx, tx, p.a.config.RuntimeRole, "milvago_projector")
			if mutation == "index" {
				if err == nil {
					t.Fatal("chronology migration accepted an incompatible index")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var readable bool
			if err = tx.QueryRow(ctx, `SELECT has_any_column_privilege($1,'public.readmodel_conversation_starts','SELECT')`, p.a.config.RuntimeRole).Scan(&readable); err != nil || readable {
				t.Fatal("chronology migration retained a direct column grant", readable, err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			_, err = p.a.db.Exec(ctx, `SELECT first_at FROM public.readmodel_conversation_starts`)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Fatal("repaired chronology column remained readable", err)
			}
		})
	}
}
