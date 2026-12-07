package app

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func newConversationGlobalEligibleFixture(t *testing.T) *projectionFixture {
	t.Helper()
	p, _ := newConversationGlobalOverlayFixture(t)
	tx, err := p.admin.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationGlobalEligibleOverlay(context.Background(), tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("MILVAGO_PRODUCTION_ELIGIBLE_SOURCE_CONTROL") == "1" {
		var definition string
		if err := p.admin.QueryRow(context.Background(), `SELECT pg_get_functiondef('public.conversation_global_eligible_hour_headers(uuid,uuid,text,text,text,timestamptz[])'::regprocedure)`).Scan(&definition); err != nil {
			t.Fatal(err)
		}
		const predicate = "AND e.occurred_at>=$11 AND e.occurred_at<=$12"
		if strings.Count(definition, predicate) != 1 {
			t.Fatal("eligible source negative-control predicate changed")
		}
		definition = strings.Replace(definition, predicate, "AND e.occurred_at IS NOT NULL", 1)
		if _, err := p.admin.Exec(context.Background(), definition); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION IF EXISTS
 public.conversation_global_eligible_bulk_map(uuid,uuid[],text[],text[],text[],jsonb,integer),
 public.conversation_global_eligible_frame(uuid,uuid,text,text,text),
 public.conversation_global_eligible_raw_overlay(uuid,uuid,text,text,text),
 public.conversation_global_eligible_hour_headers(uuid,uuid,text,text,text,timestamptz[]),
 public.conversation_global_eligible_correlation_headers(uuid,uuid,text,text,text,timestamptz[]),
 public.conversation_global_correlation_hours(uuid,uuid,text,text,text),
 public.conversation_global_policy_hours(uuid,uuid,text,text,text,boolean),
 public.conversation_global_eligible_hours(uuid,uuid,text,text,text)`); err != nil {
			t.Error(err)
		}
	})
	return p
}

func assertEligibleGlobalOracle(t *testing.T, p *projectionFixture) {
	t.Helper()
	read := beginConversationRawStateWork(t, p)
	defer rollbackReadmodelWork(read)
	if err := pinConversationGlobalSourceNowait(context.Background(), read, p.org); err != nil {
		t.Fatal(err)
	}
	var rawMismatch, canonicalMismatch int
	if err := read.QueryRow(context.Background(), `WITH frame AS MATERIALIZED (
 SELECT * FROM public.conversation_global_eligible_frame($1,$2,'browser','chrome','chatgpt.com')
 ), policy AS MATERIALIZED (
 SELECT greatest(statement_timestamp()-s.retention_days*interval '24 hours',f.retained_after) AS floor_at
 FROM public.settings s LEFT JOIN public.conversation_read_floors f USING(organization_id) WHERE s.organization_id=$1
 ), source AS MATERIALIZED (
 SELECT e.* FROM public.shadow_events e,policy p WHERE e.organization_id=$1 AND e.device_id=$2
 AND e.source='browser' AND e.tool='chrome' AND e.provider='chatgpt.com'
 AND e.occurred_at>=p.floor_at AND e.occurred_at<=statement_timestamp()
 ), links AS (SELECT correlation_id,min(conversation_id) AS conversation_id FROM source WHERE correlation_id<>'' AND conversation_id<>'' GROUP BY correlation_id),
 heads AS (
 SELECT CASE WHEN conversation_id<>'' THEN 'conv:'||conversation_id WHEN correlation_id<>'' THEN 'corr:'||correlation_id ELSE 'event:'||id::text END AS initial_key,
 date_trunc('hour',occurred_at,'UTC') AS hour,min(occurred_at) AS first_at,bool_or(kind IN ('prompt','response')) AS messages
 FROM source WHERE NOT(kind='navigation' AND conversation_id='' AND correlation_id='') GROUP BY 1,2
 ), expected_raw AS (
 SELECT h.initial_key,CASE WHEN h.initial_key LIKE 'corr:%' THEN coalesce('conv:'||l.conversation_id,h.initial_key) ELSE h.initial_key END AS normalized_key,
 min(h.first_at) AS first_at,count(*)::bigint AS head_count,count(*) FILTER(WHERE h.messages)::bigint AS message_head_count
 FROM heads h LEFT JOIN links l ON h.initial_key='corr:'||l.correlation_id GROUP BY 1,2
 ), replacement_raw AS MATERIALIZED (
 SELECT r.* FROM frame f CROSS JOIN LATERAL jsonb_to_recordset(f.raw_states)
 r(initial_key text,normalized_key text,first_at timestamptz,head_count bigint,message_head_count bigint)
 ), replacement_canonical AS MATERIALIZED (
 SELECT r.* FROM frame f CROSS JOIN LATERAL jsonb_to_recordset(f.canonical_states)
 r(initial_key text,first_at timestamptz,raw_count bigint,message_raw_count bigint)
 ), previous_raw AS (
 SELECT initial_key,normalized_key,first_at,head_count,message_head_count FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND device_id=$2 AND staged_generation IS NULL AND head_count>0
 UNION ALL SELECT s.initial_key,s.normalized_key,s.first_at,s.head_count,s.message_head_count FROM public.readmodel_conversation_raw_stage s
 JOIN public.readmodel_conversation_raw b USING(organization_id,device_id,source,tool,provider,initial_key)
 JOIN public.readmodel_conversation_global_epoch e USING(organization_id)
 WHERE s.organization_id=$1 AND s.device_id=$2 AND s.generation=b.staged_generation AND s.side=CASE WHEN e.phase='committed' THEN 1 ELSE 0 END AND s.head_count>0
 ), actual_raw AS (
 SELECT b.* FROM previous_raw b WHERE NOT EXISTS(SELECT 1 FROM replacement_raw r WHERE r.initial_key=b.initial_key)
 UNION ALL SELECT * FROM replacement_raw WHERE head_count>0
 ), expected_canonical AS (
 SELECT normalized_key AS initial_key,min(first_at) AS first_at,count(*)::bigint AS raw_count,count(*) FILTER(WHERE message_head_count>0)::bigint AS message_raw_count FROM expected_raw GROUP BY normalized_key
 ), previous_canonical AS (
 SELECT initial_key,first_at,raw_count,message_raw_count FROM public.readmodel_conversation_global WHERE organization_id=$1 AND device_id=$2 AND staged_generation IS NULL AND raw_count>0
 UNION ALL SELECT s.initial_key,s.first_at,s.raw_count,s.message_raw_count FROM public.readmodel_conversation_global_stage s
 JOIN public.readmodel_conversation_global b USING(organization_id,device_id,source,tool,provider,initial_key)
 JOIN public.readmodel_conversation_global_epoch e USING(organization_id)
 WHERE s.organization_id=$1 AND s.device_id=$2 AND s.generation=b.staged_generation AND s.side=CASE WHEN e.phase='committed' THEN 1 ELSE 0 END AND s.raw_count>0
 ), actual_canonical AS (
 SELECT b.* FROM previous_canonical b WHERE NOT EXISTS(SELECT 1 FROM replacement_canonical r WHERE r.initial_key=b.initial_key)
 UNION ALL SELECT * FROM replacement_canonical WHERE raw_count>0
 ) SELECT
 (SELECT count(*) FROM expected_raw e FULL JOIN actual_raw a USING(initial_key) WHERE e.initial_key IS NULL OR a.initial_key IS NULL OR (e.normalized_key,e.first_at,e.head_count,e.message_head_count) IS DISTINCT FROM (a.normalized_key,a.first_at,a.head_count,a.message_head_count)),
 (SELECT count(*) FROM expected_canonical e FULL JOIN actual_canonical a USING(initial_key) WHERE e.initial_key IS NULL OR a.initial_key IS NULL OR (e.first_at,e.raw_count,e.message_raw_count) IS DISTINCT FROM (a.first_at,a.raw_count,a.message_raw_count))`, p.org, p.device).Scan(&rawMismatch, &canonicalMismatch); err != nil || rawMismatch != 0 || canonicalMismatch != 0 {
		t.Fatal("eligible global frame differs from independent current-source oracle", rawMismatch, canonicalMismatch, err)
	}
}

func clearEligibleFixtureWork(t *testing.T, p *projectionFixture) {
	t.Helper()
	if _, err := p.admin.Exec(context.Background(), `DELETE FROM public.readmodel_work WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
}

func TestConversationGlobalEligibleOverlayFiltersPublishedExpiredAndFutureLinks(t *testing.T) {
	p := newConversationGlobalEligibleFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	old := now.Truncate(24*time.Hour).AddDate(0, 0, -60).Add(8 * time.Hour)
	recent := old.AddDate(0, 0, 59)
	future := now.Add(4 * time.Minute).Truncate(time.Microsecond)
	for _, at := range []time.Time{old, recent, future} {
		prepareFixtureFactDay(t, p.admin, at)
	}
	tx := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, tx, 1, old, "response", "synthetic-eligible-link", "synthetic-expired")
	seedGlobalSource(t, p, tx, 2, recent, "prompt", "synthetic-eligible-link", "")
	seedGlobalSource(t, p, tx, 3, future, "response", "synthetic-eligible-link", "synthetic-future")
	for _, at := range []time.Time{old, recent, future} {
		publishGlobalSource(t, p, tx, at.Truncate(time.Hour))
	}
	if _, err := tx.Exec(ctx, `UPDATE public.settings SET retention_days=30 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	clearEligibleFixtureWork(t, p)
	assertEligibleGlobalOracle(t, p)
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=90 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	assertEligibleGlobalOracle(t, p)
	read := beginConversationRawStateWork(t, p)
	defer rollbackReadmodelWork(read)
	if err := pinConversationGlobalSourceNowait(context.Background(), read, p.org); err != nil {
		t.Fatal(err)
	}
	for mode := 0; mode < 3; mode++ {
		var count int
		var group string
		if err := read.QueryRow(ctx, `SELECT count(*),min(group_key) FROM public.conversation_global_eligible_bulk_map($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'[["corr:synthetic-eligible-link"]]'::jsonb,$3)`, p.org, p.device, mode).Scan(&count, &group); err != nil || count != 1 || group != "corr:synthetic-eligible-link" {
			t.Fatal("eligible bulk classification reused an expired or future link", mode, count, group, err)
		}
	}
}

func TestConversationGlobalEligibleOverlayReconstructsBothPartialBoundaryDays(t *testing.T) {
	p := newConversationGlobalEligibleFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	floor := now.Truncate(24*time.Hour).AddDate(0, 0, -2).Add(8 * time.Hour)
	old, recent, future := floor.Add(-10*time.Minute), floor.Add(10*time.Minute), now.Add(4*time.Minute).Truncate(time.Microsecond)
	for _, at := range []time.Time{old, recent, future} {
		prepareFixtureFactDay(t, p.admin, at)
	}
	tx := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, tx, 1, old, "response", "synthetic-eligible-boundary", "synthetic-boundary-expired")
	seedGlobalSource(t, p, tx, 2, recent, "prompt", "synthetic-eligible-boundary", "")
	seedGlobalSource(t, p, tx, 3, future, "response", "synthetic-eligible-boundary", "synthetic-boundary-future")
	for _, at := range []time.Time{old, recent, future} {
		publishGlobalSource(t, p, tx, at.Truncate(time.Hour))
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.conversation_read_floors(organization_id,retained_after) VALUES($1,$2)
 ON CONFLICT(organization_id) DO UPDATE SET retained_after=excluded.retained_after`, p.org, floor); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	clearEligibleFixtureWork(t, p)
	assertEligibleGlobalOracle(t, p)
	if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET conversation_id='synthetic-eligible-new' WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000002'`, p.org); err != nil {
		t.Fatal(err)
	}
	assertEligibleGlobalOracle(t, p)
}

func TestConversationGlobalEligibleOverlayDefersExcessPolicyDaysBeforeSourceIO(t *testing.T) {
	p := newConversationGlobalEligibleFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=30 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -90)
	for n := 0; n < 33; n++ {
		at := day.AddDate(0, 0, n).Add(time.Hour)
		prepareFixtureFactDay(t, p.admin, at)
		tx := beginConversationRawStateWork(t, p)
		seedGlobalSource(t, p, tx, n+1, at, "prompt", "", "synthetic-excess-policy")
		publishGlobalSource(t, p, tx, at)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	clearEligibleFixtureWork(t, p)
	holder, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(ctx)
	lock, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(lock)
	if _, err := lock.Exec(ctx, `LOCK TABLE ONLY `+pgx.Identifier{"milvago_storage", "shadow_events_d" + day.Format("20060102")}.Sanitize()+` IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	read := beginConversationRawStateWork(t, p)
	defer rollbackReadmodelWork(read)
	if err := pinConversationGlobalSourceNowait(context.Background(), read, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := read.Exec(ctx, `SET LOCAL statement_timeout='2s'`); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	err = read.QueryRow(ctx, `SELECT raw_states FROM public.conversation_global_eligible_frame($1,$2,'browser','chrome','chatgpt.com')`, p.org, p.device).Scan(&raw)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "54000" || failure.ConstraintName != "milvago_conversation_global_backlog" {
		t.Fatal("excess policy days opened source or returned incomplete state", err)
	}
}

func TestConversationGlobalEligibleOverlayRejectsUnpinnedAndUnauthorizedReads(t *testing.T) {
	p := newConversationGlobalEligibleFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	expect := func(query, code string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, `SAVEPOINT eligible_global_guard`); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Exec(ctx, query, append([]any{pgx.QueryExecModeSimpleProtocol}, args...)...)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code {
			t.Fatal("eligible global reader accepted an invalid authority or frame", code, err)
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT eligible_global_guard; RELEASE SAVEPOINT eligible_global_guard`); err != nil {
			t.Fatal(err)
		}
	}
	const hours = `SELECT public.conversation_global_eligible_hours($1,$2,'browser','chrome','chatgpt.com')`
	expect(hours, "55000", p.org, p.device)
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{p.a.config.RuntimeRole, "milvago_projector", "milvago_lookup"} {
		expect(`SET LOCAL ROLE `+pgx.Identifier{role}.Sanitize()+`; `+hours, "42501", p.org, p.device)
		expect(`SET LOCAL ROLE `+pgx.Identifier{role}.Sanitize()+`; SELECT * FROM public.conversation_global_eligible_frame($1,$2,'browser','chrome','chatgpt.com')`, "42501", p.org, p.device)
		expect(`SET LOCAL ROLE `+pgx.Identifier{role}.Sanitize()+`; SELECT public.conversation_global_policy_hours($1,$2,'browser','chrome','claude.ai',true)`, "42501", p.org, p.device)
		expect(`SET LOCAL ROLE `+pgx.Identifier{role}.Sanitize()+`; SELECT * FROM public.conversation_global_eligible_correlation_headers($1,$2,'browser','chrome','claude.ai',ARRAY[date_trunc('hour',statement_timestamp())])`, "42501", p.org, p.device)
	}
	expect(hours, "42501", "d8990000-0000-4000-8000-000000000001", p.device)
	expect(hours, "42501", p.org, "d8990000-0000-4000-8000-000000000001")
	expect(`SELECT set_config('milvago.organization_id','',true); `+hours, "42501", p.org, p.device)
	expect(`DELETE FROM public.settings WHERE organization_id=$1; `+hours, "55000", p.org, p.device)
	expect(`INSERT INTO public.conversation_read_floors(organization_id,retained_after) VALUES($1,statement_timestamp()+interval '1 day')
 ON CONFLICT(organization_id) DO UPDATE SET retained_after=excluded.retained_after; `+hours, "55000", p.org, p.device)
	expect(`SELECT * FROM public.conversation_global_eligible_bulk_map($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'{"image":"synthetic"}'::jsonb,0)`, "22023", p.org, p.device)
	if _, err := tx.Exec(ctx, `SAVEPOINT eligible_global_acl; GRANT EXECUTE ON FUNCTION public.conversation_global_eligible_frame(uuid,uuid,text,text,text) TO milvago_lookup`); err != nil {
		t.Fatal(err)
	}
	if err := initializeConversationGlobalEligibleOverlay(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil || !strings.Contains(err.Error(), "incompatible") {
		t.Fatal("eligible global initializer accepted an unexpected execution grant", err)
	}
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT eligible_global_acl; RELEASE SAVEPOINT eligible_global_acl`); err != nil {
		t.Fatal(err)
	}
}
