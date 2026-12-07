package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newConversationGlobalRetirementFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newConversationGlobalCoverageFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationGlobalRetirement(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION IF EXISTS public.advance_conversation_global_retirement(uuid,uuid,integer),public.stage_conversation_global_retirement_keys(uuid,uuid,jsonb),public.commit_conversation_global_retirement(uuid,uuid),
 public.lock_conversation_global_retirement_stage(uuid,uuid),public.require_conversation_global_retirement_stage(uuid,uuid);
 DROP TABLE IF EXISTS public.readmodel_conversation_global_retirement;
 DROP INDEX IF EXISTS public.readmodel_conversation_starts_retirement,public.readmodel_conversation_correlations_retirement,public.readmodel_work_conversation_day`); err != nil {
			t.Error(err)
		}
	})
	return p, pool
}

func publishAndCertifyRetirementFixture(t *testing.T, p *projectionFixture, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	for n := 0; n < 8; n++ {
		pass, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
		if err != nil {
			t.Fatal(err)
		}
		if pass.Published == 0 {
			break
		}
	}
	completeGlobalCalendarFixture(t, p)
	if ready, err := certifyConversationGlobalCoverage(ctx, pool, p.org); err != nil || !ready {
		t.Fatal("retirement fixture was not actually published and certified", ready, err)
	}
}

func TestConversationGlobalRetirementResumesBoundedPrefixesAndStagesLiveChangesBehindCursor(t *testing.T) {
	p, pool := newConversationGlobalRetirementFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096)
	prepareFixtureFactDay(t, p.admin, day)
	prepareFixtureFactDay(t, p.admin, day.Add(24*time.Hour))
	tx := beginConversationRawStateWork(t, p)
	seedRetirementSource(t, p, tx, day)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	zero := seedGlobalBackfillZeroDevice(t, p, day)
	publishAndCertifyRetirementFixture(t, p, pool)
	first, err := stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, day, 1)
	if err != nil || first.Examined != 1 || first.Applied != 1 || first.Prepared || first.Waiting {
		t.Fatal("first physical zero-device prefix was skipped", first, err)
	}
	var zeroStages int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1 AND device_id=$2`, p.org, zero.device).Scan(&zeroStages); err != nil || zeroStages != 2 {
		t.Fatal("zero UUID was treated as an empty cursor sentinel", zeroStages, err)
	}
	// This new key sorts before the persisted cursor. The live publisher must
	// stage it even though the enumerator will not revisit its physical prefix.
	seedConversationWorkerSource(t, zero, day.Add(time.Minute), 2, "synthetic-behind-cursor", "")
	live, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
	if err != nil || live.Published != 1 {
		t.Fatal("retirement batch failed to release its live-publication gate", live, err)
	}
	prepared := false
	examined := first.Examined
	for n := 0; n < 16; n++ {
		pass, err := stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, day, 1)
		if err != nil || pass.Examined > 1 || pass.Waiting {
			t.Fatal("resumable key batch exceeded its bound", pass, err)
		}
		examined += pass.Examined
		if pass.Prepared {
			prepared = true
			break
		}
	}
	if !prepared || examined != 5 {
		t.Fatal("retirement streams omitted or repeatedly re-enumerated published keys", prepared, examined)
	}
	view, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(view)
	assertGlobalSourceOracle(t, p, view, 0, nil)
	assertGlobalSourceOracle(t, p, view, 1, &day)
	assertGlobalSourceOracle(t, zero, view, 0, nil)
	assertGlobalSourceOracle(t, zero, view, 1, &day)
	var facts int
	if err = view.QueryRow(ctx, `SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND occurred_at>=$2 AND occurred_at<$2+interval '24 hours'`, p.org, day).Scan(&facts); err != nil || facts != 5 {
		t.Fatal("staging prematurely removed physical source", facts, err)
	}
}

func TestConversationGlobalRetirementCheckpointFailureRollsBackPublishedStages(t *testing.T) {
	p, pool := newConversationGlobalRetirementFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096)
	prepareFixtureFactDay(t, p.admin, day)
	prepareFixtureFactDay(t, p.admin, day.Add(24*time.Hour))
	tx := beginConversationRawStateWork(t, p)
	seedRetirementSource(t, p, tx, day)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	publishAndCertifyRetirementFixture(t, p, pool)
	if pass, err := stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, day, 1); err != nil || pass.Applied != 1 {
		t.Fatal(pass, err)
	}
	state := func() (string, int) {
		t.Helper()
		var stamp string
		var flags int
		if err := p.admin.QueryRow(ctx, `SELECT r.xmin::text,(SELECT count(*) FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND staged_generation IS NOT NULL)
 FROM public.readmodel_conversation_global_retirement r WHERE r.organization_id=$1`, p.org).Scan(&stamp, &flags); err != nil {
			t.Fatal(err)
		}
		return stamp, flags
	}
	beforeStamp, beforeFlags := state()
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_retirement_cursor_fail() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'synthetic private cursor'; END $f$;
 CREATE TRIGGER synthetic_retirement_cursor_fail AFTER UPDATE ON public.readmodel_conversation_global_retirement FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_retirement_cursor_fail()`); err != nil {
		t.Fatal(err)
	}
	_, err := stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, day, 1)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "P0001" || failure.Message != "private global conversation retirement enumeration failed" {
		t.Fatal("checkpoint failure did not abort and redact the whole batch", err)
	}
	afterStamp, afterFlags := state()
	if beforeStamp != afterStamp || beforeFlags != afterFlags {
		t.Fatal("checkpoint and staging committed separately", beforeFlags, afterFlags)
	}
	var intents int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.conversation_global_retirement_intent WHERE organization_id=$1`, p.org).Scan(&intents); err != nil || intents != 0 {
		t.Fatal("failed retirement left ingestion unnecessarily gated", intents, err)
	}
	if _, err = p.admin.Exec(ctx, `DROP TRIGGER synthetic_retirement_cursor_fail ON public.readmodel_conversation_global_retirement; DROP FUNCTION public.synthetic_retirement_cursor_fail()`); err != nil {
		t.Fatal(err)
	}
	if pass, err := stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, day, 1); err != nil || pass.Applied != 1 {
		t.Fatal("failed cursor did not retry its uncommitted key", pass, err)
	}
}

func TestConversationGlobalRetirementRefusesUncertifiedAndIneligibleDaysAndExcessAuthority(t *testing.T) {
	p, pool := newConversationGlobalRetirementFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096)
	pass, err := stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, day, 64)
	if err != nil || !pass.Waiting || pass.Prepared {
		t.Fatal("uncertified global metadata entered retirement", pass, err)
	}
	var epochs, intents int
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1),
 (SELECT count(*) FROM public.conversation_global_retirement_intent WHERE organization_id=$1)`, p.org).Scan(&epochs, &intents); err != nil || epochs != 0 || intents != 0 {
		t.Fatal("waiting for coverage left an epoch or publication gate", epochs, intents, err)
	}
	if _, err = stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, time.Now().UTC().Truncate(24*time.Hour), 64); err == nil {
		t.Fatal("retirement accepted a retained day")
	}
	for _, principal := range []*pgxpool.Pool{p.a.db, pool} {
		for _, query := range []string{`SELECT * FROM public.advance_conversation_global_retirement($1,$2,64)`, `SELECT public.commit_conversation_global_retirement($1,$2)`} {
			tx, err := tenantTx(ctx, principal, p.org)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, query, p.org, conversationFoldLease)
			rollbackReadmodelWork(tx)
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != "42501" {
				t.Fatal("restricted role obtained enumeration authority", err)
			}
		}
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `GRANT SELECT(initial_key) ON public.readmodel_conversation_global_retirement TO pg_read_all_stats`); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationGlobalRetirement(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("initializer blessed a foreign cursor column grant")
	}
}

func TestConversationGlobalRetirementPhysicalDropAndEpochRollBackTogether(t *testing.T) {
	p, pool := newConversationGlobalRetirementFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1097)
	prepareFixtureFactDay(t, p.admin, day)
	prepareFixtureFactDay(t, p.admin, day.Add(24*time.Hour))
	seed := beginConversationRawStateWork(t, p)
	seedRetirementSource(t, p, seed, day)
	if err := seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	publishAndCertifyRetirementFixture(t, p, pool)
	prepared := false
	for n := 0; n < 8; n++ {
		pass, err := stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, day, 64)
		if err != nil {
			t.Fatal(err)
		}
		if pass.Prepared {
			prepared = true
			break
		}
	}
	if !prepared {
		t.Fatal("physical retirement started before complete preparation")
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "shadow_events", day, time.Now().UTC().AddDate(0, 0, -1095)); err == nil || done {
		t.Fatal("legacy physical retirement bypassed global coordination", done, err)
	}
	if pass, err := collectConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, 1); err != nil || !pass.Waiting || pass.Complete || pass.Folded != 0 {
		t.Fatal("preparing epoch was collected", pass, err)
	}
	// Even a malformed owner epoch must not let the collector fold before DROP.
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='committed' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := collectConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, 1); err == nil || pass.Folded != 0 || pass.Complete {
		t.Fatal("collector folded physical source that still exists", pass, err)
	}
	var leaked int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.conversation_global_retirement_intent WHERE organization_id=$1`, p.org).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatal("collector failure left ingestion gated", leaked, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='preparing' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	tx := beginConversationRawStateWork(t, p)
	claimConversationFoldLease(t, p, tx)
	if err := lockConversationGlobalRetirementSource(ctx, tx); err != nil {
		t.Fatal(err)
	}
	drop := func() {
		t.Helper()
		for _, parent := range []string{"shadow_content", "shadow_events"} {
			leaf := pgx.Identifier{"milvago_storage", parent + "_d" + day.Format("20060102")}.Sanitize()
			if _, err := tx.Exec(ctx, `ALTER TABLE `+pgx.Identifier{"public", parent}.Sanitize()+` DETACH PARTITION `+leaf+`; DROP TABLE `+leaf); err != nil {
				t.Fatal(err)
			}
		}
	}
	fail := func(code string) {
		t.Helper()
		_, err := tx.Exec(ctx, `SELECT public.commit_conversation_global_retirement($1,$2)`, p.org, conversationFoldLease)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code || failure.Message != "private global conversation retirement commit failed" {
			t.Fatal("invalid physical retirement did not abort with a fixed error", code, err)
		}
	}
	verifyRollback := func() {
		t.Helper()
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT atomic_retirement; RELEASE SAVEPOINT atomic_retirement`); err != nil {
			t.Fatal(err)
		}
		var phase string
		var present bool
		if err := tx.QueryRow(ctx, `SELECT phase,to_regclass($2) IS NOT NULL FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1`, p.org, "milvago_storage.shadow_events_d"+day.Format("20060102")).Scan(&phase, &present); err != nil || phase != "preparing" || !present {
			t.Fatal("failed commit kept a physical DROP or an epoch flip", phase, present, err)
		}
		assertGlobalSourceOracle(t, p, tx, 0, nil)
		assertGlobalSourceOracle(t, p, tx, 1, &day)
	}
	if _, err := tx.Exec(ctx, `SAVEPOINT atomic_retirement`); err != nil {
		t.Fatal(err)
	}
	fail("55000")
	verifyRollback()
	if _, err := tx.Exec(ctx, `SAVEPOINT atomic_retirement`); err != nil {
		t.Fatal(err)
	}
	drop()
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,dirty_models) VALUES($1,$2,true,'shadow',$3,2)`, p.org, p.device, day); err != nil {
		t.Fatal(err)
	}
	fail("55000")
	verifyRollback()
	if _, err := tx.Exec(ctx, `SAVEPOINT atomic_retirement`); err != nil {
		t.Fatal(err)
	}
	drop()
	if _, err := tx.Exec(ctx, `UPDATE public.conversation_global_retirement_intent SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	fail("55000")
	verifyRollback()
	if _, err := tx.Exec(ctx, `CREATE FUNCTION public.synthetic_retirement_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'synthetic private audit'; END $f$;
 CREATE TRIGGER synthetic_retirement_audit_fail AFTER INSERT ON public.audit FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_retirement_audit_fail(); SAVEPOINT atomic_retirement`); err != nil {
		t.Fatal(err)
	}
	drop()
	fail("P0001")
	verifyRollback()
	if _, err := tx.Exec(ctx, `DROP TRIGGER synthetic_retirement_audit_fail ON public.audit; DROP FUNCTION public.synthetic_retirement_audit_fail()`); err != nil {
		t.Fatal(err)
	}
	drop()
	if _, err := tx.Exec(ctx, `SELECT public.commit_conversation_global_retirement($1,$2)`, p.org, conversationFoldLease); err != nil {
		t.Fatal(err)
	}
	assertGlobalSourceOracle(t, p, tx, 1, nil)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var phase string
	var audit int
	if err := p.admin.QueryRow(ctx, `SELECT phase,(SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='retention.partition.drop' AND target='shadow_events') FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1`, p.org).Scan(&phase, &audit); err != nil || phase != "committed" || audit != 1 {
		t.Fatal("physical retirement did not commit exactly one audited epoch", phase, audit, err)
	}
	complete := false
	for n := 0; n < 32; n++ {
		pass, err := collectConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, 1)
		if err != nil || pass.Folded > 1 || pass.Waiting {
			t.Fatal("bounded committed collection failed", pass, err)
		}
		if pass.Complete {
			complete = true
			break
		}
	}
	if !complete {
		t.Fatal("committed collection never completed")
	}
	var clean bool
	if err := p.admin.QueryRow(ctx, `SELECT phase='idle' AND retiring_day IS NULL
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_global_retirement WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND staged_generation IS NOT NULL)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_global WHERE organization_id=$1 AND staged_generation IS NOT NULL)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_global_stage WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_starts WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$2+interval '24 hours')
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_correlations WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$2+interval '24 hours')
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_presence_buckets WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$2+interval '24 hours')
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_presence_day_buckets WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$2+interval '24 hours')
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_backfills WHERE organization_id=$1 AND day=($2::timestamptz AT TIME ZONE 'UTC')::date)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_work WHERE organization_id=$1 AND family IN ('shadow','content') AND bucket_start>=$2 AND bucket_start<$2+interval '24 hours')
 FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1`, p.org, day).Scan(&clean); err != nil || !clean {
		t.Fatal("idle retained obsolete stages, hours, checkpoints or work", clean, err)
	}
	view := beginConversationRawStateWork(t, p)
	assertGlobalSourceOracle(t, p, view, 0, nil)
	rollbackReadmodelWork(view)
	if pass, err := collectConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, 1); err != nil || !pass.Complete || pass.Folded != 0 {
		t.Fatal("idle collection is not idempotent", pass, err)
	}
	next := day.Add(24 * time.Hour)
	if pass, err := stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, next, 64); err != nil || pass.Waiting {
		t.Fatal("collected retirement blocked the next generation", pass, err)
	}
	view = beginConversationRawStateWork(t, p)
	defer rollbackReadmodelWork(view)
	var generation int64
	if err := view.QueryRow(ctx, `SELECT generation FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1`, p.org).Scan(&generation); err != nil || generation != 2 {
		t.Fatal("retirement reused a stale generation", generation, err)
	}
	assertGlobalSourceOracle(t, p, view, 0, nil)
	assertGlobalSourceOracle(t, p, view, 1, &next)
}

func TestConversationGlobalRetirementSeeksPastLargeProcessedPrefix(t *testing.T) {
	p, _ := newConversationGlobalRetirementFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096)
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_starts(organization_id,device_id,bucket_start,source,tool,provider,initial_key,first_at,has_messages)
 SELECT $1,$2,$3,'browser','chrome','chatgpt.com','conv:synthetic-seek-'||lpad(n::text,5,'0'),$3,true FROM generate_series(1,20064)n;
 INSERT INTO public.readmodel_conversation_raw(organization_id,device_id,source,tool,provider,initial_key,normalized_key,first_at,head_count,message_head_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,initial_key,first_at,1,1 FROM public.readmodel_conversation_starts WHERE organization_id=$1;
 INSERT INTO public.readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key,first_at,raw_count,message_raw_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,first_at,1,1 FROM public.readmodel_conversation_raw WHERE organization_id=$1`, pgx.QueryExecModeSimpleProtocol, p.org, p.device, day); err != nil {
		t.Fatal(err)
	}
	prepareRetirementStage(t, p, tx, day)
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_retirement(organization_id,generation,stream,cursor_set,bucket_start,device_id,source,tool,provider,initial_key)
 VALUES($1,17,0,true,$3,$2,'browser','chrome','chatgpt.com','conv:synthetic-seek-20000')`, p.org, p.device, day); err != nil {
		t.Fatal(err)
	}
	reads := func() int64 {
		t.Helper()
		var n int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(idx_tup_fetch+seq_tup_read),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'readmodel_conversation_%'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	snapshot := func() map[string]int64 {
		t.Helper()
		result := map[string]int64{}
		rows, err := tx.Query(ctx, `SELECT relname,seq_tup_read+idx_tup_fetch FROM pg_stat_xact_user_tables WHERE relname LIKE 'readmodel_conversation_%'`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			var count int64
			if err = rows.Scan(&name, &count); err != nil {
				t.Fatal(err)
			}
			result[name] = count
		}
		if err = rows.Err(); err != nil {
			t.Fatal(err)
		}
		return result
	}
	beforeTables := snapshot()
	keys := make([]map[string]any, 64)
	for n := range keys {
		keys[n] = retirementStageKey(p, fmt.Sprintf("conv:synthetic-seek-%05d", 20001+n))
	}
	encoded, _ := json.Marshal(keys)
	_, query, found := strings.Cut(strings.ReplaceAll(conversationGlobalRetirementStageSQL, "\r\n", "\n"), " WITH wanted AS MATERIALIZED (")
	query, _, ended := strings.Cut(query, " LOOP\n")
	if !found || !ended {
		t.Fatal("cannot identify retirement staging query")
	}
	query = " WITH wanted AS MATERIALIZED (" + query
	parameters := map[string]string{"tenant": "$1::uuid", "retired_day": "$2::timestamptz", "keys": "$3::jsonb", "active_generation": "$4::bigint"}
	query = regexp.MustCompile(`[a-z_]+`).ReplaceAllStringFunc(query, func(token string) string {
		if value, ok := parameters[token]; ok {
			return value
		}
		return token
	})
	var plan []byte
	if err := tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,TIMING OFF,FORMAT JSON) `+query, p.org, day, string(encoded), int64(17)).Scan(&plan); err != nil {
		t.Fatal(err)
	}
	var plans []struct{ Plan map[string]any }
	if len(plan) > 1048576 || json.Unmarshal(plan, &plans) != nil || len(plans) != 1 {
		t.Fatal("retirement candidate plan exceeds diagnostic bound")
	}
	var visit func(map[string]any)
	visit = func(node map[string]any) {
		rows, _ := node["Actual Rows"].(float64)
		filtered, _ := node["Rows Removed by Filter"].(float64)
		loops, _ := node["Actual Loops"].(float64)
		hits, _ := node["Shared Hit Blocks"].(float64)
		blocksRead, _ := node["Shared Read Blocks"].(float64)
		if hits+blocksRead > 4096 {
			t.Logf("retirement_stage_buffer_node=%v relation=%v index=%v hits=%.0f reads=%.0f loops=%.0f", node["Node Type"], node["Relation Name"], node["Index Name"], hits, blocksRead, loops)
			if name, indexed := node["Index Name"].(string); indexed {
				var definition string
				if err := tx.QueryRow(ctx, `SELECT pg_get_indexdef(to_regclass($1))`, "milvago_storage."+name).Scan(&definition); err != nil || len(definition) > 8192 {
					t.Fatal("cannot inspect bounded fixture index definition", err)
				}
				t.Logf("retirement_stage_index_definition=%s searches=%v condition=%v filter=%v", definition, node["Index Searches"], node["Index Cond"], node["Filter"])
			}
		}
		if work := (rows + filtered) * loops; work > 512 {
			t.Logf("retirement_stage_plan_node=%v relation=%v index=%v work=%.0f loops=%.0f", node["Node Type"], node["Relation Name"], node["Index Name"], work, loops)
		}
		children, _ := node["Plans"].([]any)
		for _, child := range children {
			if next, ok := child.(map[string]any); ok {
				visit(next)
			}
		}
	}
	visit(plans[0].Plan)
	bufferHits, _ := plans[0].Plan["Shared Hit Blocks"].(float64)
	bufferReads, _ := plans[0].Plan["Shared Read Blocks"].(float64)
	if bufferHits+bufferReads > 16384 {
		t.Fatal("retirement candidate lookup rescanned index pages behind its cursor", bufferHits, bufferReads)
	}
	beforeTables = snapshot()
	before := reads()
	started := time.Now()
	var examined, applied int
	var prepared bool
	if err := tx.QueryRow(ctx, `SELECT * FROM public.advance_conversation_global_retirement($1,$2,64)`, p.org, conversationFoldLease).Scan(&examined, &applied, &prepared); err != nil || examined != 64 || applied != 64 || prepared {
		t.Fatal("seek did not consume exactly the remaining key prefix", examined, applied, prepared, err)
	}
	functionElapsed := time.Since(started)
	work := reads() - before
	if work > 4096 {
		for name, count := range snapshot() {
			if delta := count - beforeTables[name]; delta > 512 {
				t.Logf("retirement_read_relation=%s read_tuples=%d", name, delta)
			}
		}
		t.Fatal("enumerator reread its entire processed prefix", work)
	}
	t.Logf("retirement_processed_prefix=20000 next_keys=64 read_tuples=%d function_elapsed=%s diagnostic_total_elapsed=%s logical_models_only=true", work, functionElapsed, time.Since(started))
}
