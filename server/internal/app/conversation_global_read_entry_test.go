package app

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func newConversationGlobalReadEntryFixture(t *testing.T) *projectionFixture {
	t.Helper()
	p := newConversationGlobalEligibleFixture(t)
	tx, err := p.admin.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err := initializeConversationGlobalReadEntry(context.Background(), tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION IF EXISTS public.read_conversation_global_bulk(uuid,uuid[],text[],text[],text[],jsonb,integer),
 public.read_conversation_global_correlations_bulk(uuid,uuid[],text[],text[],text[],text[]),public.conversation_global_correlation_bulk_map(uuid,uuid[],text[],text[],text[],text[]),
 public.conversation_global_api_bulk_map(uuid,uuid[],text[],text[],text[],jsonb,integer),public.require_conversation_global_read_coverage(uuid)`); err != nil {
			t.Error(err)
		}
	})
	return p
}

func certifyEligibleReadEntryFixture(t *testing.T, p *projectionFixture) {
	t.Helper()
	completeGlobalCalendarFixture(t, p)
	tx := beginConversationRawStateWork(t, p)
	defer rollbackReadmodelWork(tx)
	var ready bool
	if err := tx.QueryRow(context.Background(), `SELECT public.certify_conversation_global_coverage($1)`, p.org).Scan(&ready); err != nil || !ready {
		t.Fatal("read entry fixture did not certify its actual publication", ready, err)
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestConversationGlobalReadEntryRequiresCoverageAndIncludesLivePublicationBacklog(t *testing.T) {
	p := newConversationGlobalReadEntryFixture(t)
	ctx := context.Background()
	old := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -60).Add(8 * time.Hour)
	recent := old.AddDate(0, 0, 59)
	for _, at := range []time.Time{old, recent} {
		prepareFixtureFactDay(t, p.admin, at)
	}
	seed := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, seed, 1, old, "response", "synthetic-public-link", "synthetic-public-expired")
	seedGlobalSource(t, p, seed, 2, recent, "prompt", "synthetic-public-link", "")
	publishGlobalSource(t, p, seed, old)
	publishGlobalSource(t, p, seed, recent)
	if _, err := seed.Exec(ctx, `UPDATE public.settings SET retention_days=30 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err := seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	clearEligibleFixtureWork(t, p)
	read := func(mode int, keys string) (int, string, error) {
		t.Helper()
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			return 0, "", err
		}
		defer rollbackReadmodelWork(tx)
		if err := sharedBarrier(ctx, tx, p.org, true); err != nil {
			return 0, "", err
		}
		if err := pinConversationGlobalSourceNowait(ctx, tx, p.org); err != nil {
			return 0, "", err
		}
		var count int
		var group string
		err = tx.QueryRow(ctx, `SELECT count(*),coalesce(min(group_key),'') FROM public.read_conversation_global_bulk($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],$4::jsonb,$3)`, p.org, p.device, mode, keys).Scan(&count, &group)
		return count, group, err
	}
	const opening = `[["corr:synthetic-public-link"]]`
	_, _, err := read(0, opening)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "55000" || failure.ConstraintName != "milvago_conversation_global_coverage" {
		t.Fatal("runtime global reader used uncertified initial storage", err)
	}
	certifyEligibleReadEntryFixture(t, p)
	for mode := 0; mode < 3; mode++ {
		if count, group, err := read(mode, opening); err != nil || count != 1 || group != "corr:synthetic-public-link" {
			t.Fatal("runtime global reader changed current-policy mapping", mode, count, group, err)
		}
	}
	// This work is newer than the fixed initial publication fence. The reader
	// must reconstruct it exactly instead of waiting for a gap in live traffic.
	seed = beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, seed, 3, recent.Add(time.Minute), "response", "synthetic-public-link", "synthetic-public-current")
	if err := seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertEligibleGlobalOracle(t, p)
	if count, group, err := read(0, `[["conv:synthetic-public-current"]]`); err != nil || count != 1 || group != "conv:synthetic-public-current" {
		t.Fatal("runtime global reader ignored source newer than its publication fence", count, group, err)
	}
	// Forward requests use current normalized chronology keys. Once its raw
	// correlation aliases a named thread, that orphan point no longer exists.
	if count, _, err := read(0, opening); err != nil || count != 0 {
		t.Fatal("runtime global reader retained a superseded orphan chronology point", count, err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.readmodel_conversation_global_coverage WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	_, _, err = read(0, opening)
	if !errors.As(err, &failure) || failure.Code != "55000" || failure.ConstraintName != "milvago_conversation_global_coverage" {
		t.Fatal("runtime global reader reused a missing certificate", err)
	}
}

func TestConversationGlobalReadEntryRejectsMissingPinsRolesAndUnexpectedGrants(t *testing.T) {
	p := newConversationGlobalReadEntryFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	expect := func(query, code string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, `SAVEPOINT global_entry_guard`); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Exec(ctx, query, append([]any{pgx.QueryExecModeSimpleProtocol}, args...)...)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code {
			t.Fatal("global read entry accepted an unauthorized caller or invalid frame", code, err)
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT global_entry_guard; RELEASE SAVEPOINT global_entry_guard`); err != nil {
			t.Fatal(err)
		}
	}
	const query = `SELECT * FROM public.read_conversation_global_bulk($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'[["corr:synthetic-public-link"]]'::jsonb,0)`
	expect(query, "55000", p.org, p.device)
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	expect(query, "42501", p.org, p.device)
	if err := sharedBarrier(ctx, tx, p.org, true); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"milvago_projector", "milvago_lookup"} {
		expect(`SET LOCAL ROLE `+pgx.Identifier{role}.Sanitize()+`; `+query, "42501", p.org, p.device)
		expect(`SET LOCAL ROLE `+pgx.Identifier{role}.Sanitize()+`; SELECT * FROM public.read_conversation_global_correlations_bulk($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],ARRAY['synthetic-public-link'])`, "42501", p.org, p.device)
	}
	expect(`SET LOCAL ROLE `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()+`; SELECT * FROM public.conversation_global_api_bulk_map($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'[["corr:synthetic-public-link"]]'::jsonb,0)`, "42501", p.org, p.device)
	expect(`SET LOCAL ROLE `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()+`; SELECT * FROM public.readmodel_conversation_global`, "42501")
	expect(query, "42501", "d8990000-0000-4000-8000-000000000001", p.device)
	expect(`SELECT * FROM public.read_conversation_global_bulk($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'{"image":"synthetic"}'::jsonb,0)`, "22023", p.org, p.device)
	if _, err := tx.Exec(ctx, `SAVEPOINT global_entry_acl; GRANT EXECUTE ON FUNCTION public.read_conversation_global_bulk(uuid,uuid[],text[],text[],text[],jsonb,integer) TO milvago_lookup`); err != nil {
		t.Fatal(err)
	}
	if err := initializeConversationGlobalReadEntry(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil || !strings.Contains(err.Error(), "incompatible") {
		t.Fatal("global read entry accepted an unexpected caller grant", err)
	}
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT global_entry_acl; RELEASE SAVEPOINT global_entry_acl`); err != nil {
		t.Fatal(err)
	}
}

func TestConversationGlobalReadEntryHTTPRefusesUncertifiedStorageAfterAuthorization(t *testing.T) {
	p := newConversationGlobalReadEntryFixture(t)
	entered := 0
	p.a.console("GET /api/global-read-entry-test", permOverviewRead, func(_ http.ResponseWriter, r *http.Request, tx pgx.Tx, _ *Session) error {
		entered++
		if err := pinConversationGlobalSourceNowait(r.Context(), tx, p.org); err != nil {
			return err
		}
		var count int
		return tx.QueryRow(r.Context(), `SELECT count(*) FROM public.read_conversation_global_bulk($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'[["corr:synthetic-http-entry"]]'::jsonb,0)`, p.org, p.device).Scan(&count)
	})
	unauthorized := httptest.NewRecorder()
	p.a.Handler().ServeHTTP(unauthorized, httptest.NewRequest("GET", "/api/global-read-entry-test", nil))
	requireHTTP(t, unauthorized, 401)
	if entered != 0 {
		t.Fatal("unauthenticated caller reached the global SQL reader")
	}
	response := p.callAs("GET", "/api/global-read-entry-test", nil, p.owner, p.csrf, "")
	requireHTTP(t, response, 503)
	if entered != 1 || response.Header().Get("Retry-After") != "2" || !strings.Contains(response.Body.String(), "readmodel_not_ready") || strings.Contains(response.Body.String(), "SQLSTATE") || strings.Contains(response.Body.String(), "read_conversation_global_bulk") {
		t.Fatal("real uncertified read lost its safe retry response", entered, response.Header(), response.Body.String())
	}
	requireFixturePoolAcquiredConns(t, p.a.db, 0)
}

func TestConversationGlobalReadEntryExistingConversationsRouteUsesCertifiedFrames(t *testing.T) {
	p := newConversationGlobalReadEntryFixture(t)
	ctx := context.Background()
	old := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -60).Add(8 * time.Hour)
	recent := old.AddDate(0, 0, 59)
	for _, at := range []time.Time{old, recent} {
		prepareFixtureFactDay(t, p.admin, at)
	}
	seed := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, seed, 1, old, "response", "synthetic-route-link", "synthetic-route-expired")
	seedGlobalSource(t, p, seed, 2, recent, "prompt", "synthetic-route-link", "")
	publishGlobalSource(t, p, seed, old)
	publishGlobalSource(t, p, seed, recent)
	if _, err := seed.Exec(ctx, `UPDATE public.settings SET retention_days=30 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err := seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	clearEligibleFixtureWork(t, p)
	path := "/api/shadow/conversations?device_id=" + p.device + "&from=" + recent.Add(-time.Minute).Format(time.RFC3339) + "&to=" + recent.Add(2*time.Minute).Format(time.RFC3339)
	response := p.callAs("GET", path, nil, p.owner, p.csrf, "")
	requireHTTP(t, response, 503)
	if !strings.Contains(response.Body.String(), "readmodel_not_ready") || response.Header().Get("Retry-After") != "2" {
		t.Fatal("existing Conversations route bypassed its global coverage refusal", response.Body.String())
	}
	certifyEligibleReadEntryFixture(t, p)
	response = p.callAs("GET", path, nil, p.owner, p.csrf, "")
	requireHTTP(t, response, 200)
	var result struct {
		Items []ConversationView `json:"items"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || len(result.Items) != 1 || result.Items[0].Prompts != 1 || result.Items[0].Responses != 0 || !result.Items[0].StartedAt.Equal(recent) {
		t.Fatal("existing Conversations route lost the visible orphan or reused expired history", err, response.Body.String())
	}
	requireFixturePoolAcquiredConns(t, p.a.db, 0)
}

func TestConversationGlobalReadEntryCorrelationsKeepNamedOnlyMinimaAndScopeOrdinals(t *testing.T) {
	p := newConversationGlobalReadEntryFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	old := now.Truncate(24*time.Hour).AddDate(0, 0, -60).Add(8 * time.Hour)
	recent := old.AddDate(0, 0, 58)
	future := now.Add(4 * time.Minute).Truncate(time.Microsecond)
	for _, at := range []time.Time{old, recent, future} {
		prepareFixtureFactDay(t, p.admin, at)
	}
	seed := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, seed, 1, old, "response", "synthetic-named-correlation", "a-expired")
	seedGlobalSource(t, p, seed, 2, recent, "response", "synthetic-named-correlation", "z-clean")
	seedGlobalSource(t, p, seed, 3, future, "response", "synthetic-named-correlation", "0-future")
	for _, at := range []time.Time{old, recent, future} {
		publishGlobalSource(t, p, seed, at.Truncate(time.Hour))
	}
	if _, err := seed.Exec(ctx, `UPDATE public.settings SET retention_days=30 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err := seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	clearEligibleFixtureWork(t, p)
	certifyEligibleReadEntryFixture(t, p)
	var aliases int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND initial_key='corr:synthetic-named-correlation'`, p.org).Scan(&aliases); err != nil || aliases != 0 {
		t.Fatal("named-only fixture unexpectedly has a raw orphan alias", aliases, err)
	}
	check := func(want string, expected int) {
		t.Helper()
		read, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(read)
		if err := sharedBarrier(ctx, read, p.org, true); err != nil {
			t.Fatal(err)
		}
		if err := pinConversationGlobalSourceNowait(ctx, read, p.org); err != nil {
			t.Fatal(err)
		}
		var count int
		var value string
		var indices []int
		if err := read.QueryRow(ctx, `SELECT count(*),coalesce(min(conversation_id),''),coalesce(array_agg(request_index ORDER BY request_index),ARRAY[]::integer[])
 FROM public.milvago_conversation_correlation_bulk_keys($1,ARRAY[$2::uuid,$2::uuid,$2::uuid],ARRAY['browser','browser','browser'],ARRAY['chrome','chrome','chrome'],ARRAY['chatgpt.com','chatgpt.com','chatgpt.com'],ARRAY['synthetic-named-correlation','synthetic-missing-correlation','synthetic-named-correlation'])`, p.org, p.device).Scan(&count, &value, &indices); err != nil || count != expected || value != want || expected == 2 && (len(indices) != 2 || indices[0] != 1 || indices[1] != 3) {
			t.Fatal("global correlation reader reused expired/future state or lost duplicate ordinals", count, value, indices, err)
		}
		if err := read.QueryRow(ctx, `SELECT count(*),coalesce(min(conversation_id),'') FROM public.milvago_conversation_correlation_keys($1,$2,'browser','chrome','chatgpt.com',ARRAY['synthetic-named-correlation','synthetic-named-correlation'])`, p.org, p.device).Scan(&count, &value); err != nil || count != expected/2 || value != want {
			t.Fatal("single global correlation wrapper changed key deduplication", count, value, err)
		}
	}
	check("z-clean", 2)
	seed = beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, seed, 4, recent.Add(time.Minute), "response", "synthetic-named-correlation", "b-live")
	if err := seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	check("b-live", 2)
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.shadow_events WHERE organization_id=$1 AND id IN ('d7820000-0000-4000-8000-000000000002','d7820000-0000-4000-8000-000000000004')`, p.org); err != nil {
		t.Fatal(err)
	}
	check("", 0)
}

func TestConversationGlobalReadEntryCorrelationLookupBoundsLargeUnrelatedPrefix(t *testing.T) {
	p := newConversationGlobalReadEntryFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -2).Add(8 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seed := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, seed, 1, at, "response", "zz-synthetic-point", "synthetic-point-thread")
	publishGlobalSource(t, p, seed, at)
	if err := seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	clearEligibleFixtureWork(t, p)
	// Synthetic unrelated summaries exercise index positioning, not physical
	// fleet capacity. The queried point itself has a real published source fact.
	for first := 1; first <= 120000; first += 4000 {
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_conversation_correlations(organization_id,device_id,bucket_start,source,tool,provider,correlation_id,conversation_id)
 SELECT $1,$2,$3,'browser','chrome','chatgpt.com','a-noise/'||lpad(n::text,8,'0'),'synthetic-unrelated' FROM generate_series($4::integer,$4::integer+3999)n`, p.org, p.device, at, first); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, `ANALYZE public.readmodel_conversation_correlations`); err != nil {
		t.Fatal(err)
	}
	certifyEligibleReadEntryFixture(t, p)
	read, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(read)
	if err := sharedBarrier(ctx, read, p.org, true); err != nil {
		t.Fatal(err)
	}
	if err := pinConversationGlobalSourceNowait(ctx, read, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := read.Exec(ctx, `SET LOCAL statement_timeout='2s'`); err != nil {
		t.Fatal(err)
	}
	const query = `SELECT * FROM public.milvago_conversation_correlation_bulk_keys($1,array_fill($2::uuid,ARRAY[256]),array_fill('browser'::text,ARRAY[256]),array_fill('chrome'::text,ARRAY[256]),array_fill('chatgpt.com'::text,ARRAY[256]),array_fill('zz-synthetic-point'::text,ARRAY[256]))`
	var valid bool
	if err := read.QueryRow(ctx, `SELECT count(*)=256 AND count(DISTINCT request_index)=256 AND min(request_index)=1 AND max(request_index)=256 AND bool_and(conversation_id='synthetic-point-thread') FROM (`+query+`) p`, p.org, p.device).Scan(&valid); err != nil || !valid {
		t.Fatal("large-prefix lookup changed its published value or duplicate ordinals", valid, err)
	}
	var raw []byte
	if err := read.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) `+query, p.org, p.device).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var plans []struct {
		Plan struct {
			Rows  float64 `json:"Actual Rows"`
			Hits  int     `json:"Shared Hit Blocks"`
			Reads int     `json:"Shared Read Blocks"`
			Temps int     `json:"Temp Written Blocks"`
		} `json:"Plan"`
		Millis float64 `json:"Execution Time"`
	}
	if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
		t.Fatal("invalid bounded correlation execution plan", err)
	}
	plan := plans[0]
	if plan.Plan.Rows != 256 || plan.Plan.Hits+plan.Plan.Reads < 1 || plan.Plan.Hits+plan.Plan.Reads > 8192 || plan.Plan.Temps != 0 {
		t.Fatal("correlation lookup walked unrelated summaries or spilled", plan)
	}
	t.Logf("synthetic_summary_prefix=120000 duplicate_requests=256 query_ms=%.3f shared_buffers=%d temp_written=%d warm_fixture=true", plan.Millis, plan.Plan.Hits+plan.Plan.Reads, plan.Plan.Temps)
}

func TestConversationGlobalReadEntryMixedProviderCorrelationsCannotBypassGlobalCoverage(t *testing.T) {
	p := newConversationGlobalReadEntryFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	old := now.Truncate(24*time.Hour).AddDate(0, 0, -60).Add(8 * time.Hour)
	recent := old.AddDate(0, 0, 58)
	future := now.Add(4 * time.Minute).Truncate(time.Microsecond)
	for _, at := range []time.Time{old, recent, future} {
		prepareFixtureFactDay(t, p.admin, at)
	}
	seed := beginConversationRawStateWork(t, p)
	for n, at := range []time.Time{old, recent, future} {
		seedGlobalSource(t, p, seed, n+1, at, "response", "synthetic-mixed-link", []string{"a-chat-expired", "z-chat", "0-chat-future"}[n])
		seedGlobalSource(t, p, seed, n+4, at, "response", "synthetic-mixed-link", []string{"a-claude-expired", "z-claude", "0-claude-future"}[n])
	}
	if _, err := seed.Exec(ctx, `UPDATE public.shadow_events SET provider='claude.ai' WHERE organization_id=$1 AND id IN ('d7820000-0000-4000-8000-000000000004','d7820000-0000-4000-8000-000000000005','d7820000-0000-4000-8000-000000000006');
 UPDATE public.settings SET retention_days=30 WHERE organization_id=$1`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{old, recent, future} {
		publishGlobalSource(t, p, seed, at.Truncate(time.Hour))
	}
	if err := seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	clearEligibleFixtureWork(t, p)
	read := func(want map[int]string) {
		t.Helper()
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if err := sharedBarrier(ctx, tx, p.org, true); err != nil {
			t.Fatal(err)
		}
		if err := pinConversationGlobalSourceNowait(ctx, tx, p.org); err != nil {
			t.Fatal(err)
		}
		var raw []byte
		err = tx.QueryRow(ctx, `SELECT coalesce(jsonb_object_agg(request_index,conversation_id),'{}') FROM public.milvago_conversation_correlation_bulk_keys(
 $1,ARRAY[$2::uuid,$2::uuid,$2::uuid],ARRAY['browser','browser','browser'],ARRAY['chrome','chrome','chrome'],ARRAY['chatgpt.com','claude.ai','chatgpt.com'],ARRAY['synthetic-mixed-link','synthetic-mixed-link','synthetic-mixed-link'])`, p.org, p.device).Scan(&raw)
		if want == nil {
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != "55000" || failure.ConstraintName != "milvago_conversation_global_coverage" {
				t.Fatal("mixed-provider request bypassed global initial coverage", err)
			}
			return
		}
		var got map[int]string
		if err != nil || json.Unmarshal(raw, &got) != nil || !maps.Equal(got, want) {
			t.Fatal("mixed-provider correlation lookup crossed scope or retained expired/future links", string(raw), want, err)
		}
	}
	read(nil)
	certifyEligibleReadEntryFixture(t, p)
	read(map[int]string{1: "z-chat", 2: "z-claude", 3: "z-chat"})
	seed = beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, seed, 7, recent.Add(time.Minute), "response", "synthetic-mixed-link", "b-claude-live")
	if _, err := seed.Exec(ctx, `UPDATE public.shadow_events SET provider='claude.ai' WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000007'`, p.org); err != nil {
		t.Fatal(err)
	}
	if err := seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	read(map[int]string{1: "z-chat", 2: "b-claude-live", 3: "z-chat"})
}
