package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newConversationRetirementStageFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newConversationGlobalFoldFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationGlobalRetirementStage(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION IF EXISTS public.stage_conversation_global_retirement_keys(uuid,uuid,jsonb),
 public.lock_conversation_global_retirement_stage(uuid,uuid),public.require_conversation_global_retirement_stage(uuid,uuid)`); err != nil {
			t.Error(err)
		}
	})
	return p, pool
}

func retirementStageKey(p *projectionFixture, key string) map[string]any {
	return map[string]any{"device_id": p.device, "source": "browser", "tool": "chrome", "provider": "chatgpt.com", "initial_key": key}
}

func stageRetirementKeys(t *testing.T, p *projectionFixture, tx pgx.Tx, keys ...map[string]any) int {
	t.Helper()
	data, err := json.Marshal(keys)
	if err != nil {
		t.Fatal(err)
	}
	var applied int
	if err = tx.QueryRow(context.Background(), `SELECT public.stage_conversation_global_retirement_keys($1,$2,$3::jsonb)`, p.org, conversationFoldLease, string(data)).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	return applied
}

func seedRetirementSource(t *testing.T, p *projectionFixture, tx pgx.Tx, day time.Time) {
	t.Helper()
	old := day.Add(8*time.Hour + time.Minute)
	newer := old.Add(24 * time.Hour)
	seedGlobalSource(t, p, tx, 1, old, "prompt", "", "synthetic-retire-gone")
	seedGlobalSource(t, p, tx, 2, old.Add(time.Minute), "navigation", "", "synthetic-retire-keep")
	seedGlobalSource(t, p, tx, 3, old.Add(2*time.Minute), "response", "synthetic-retire-alias", "synthetic-retire-a")
	seedGlobalSource(t, p, tx, 4, newer, "response", "", "synthetic-retire-keep")
	seedGlobalSource(t, p, tx, 5, newer.Add(time.Minute), "prompt", "synthetic-retire-alias", "")
	seedGlobalSource(t, p, tx, 6, newer.Add(2*time.Minute), "response", "synthetic-retire-alias", "synthetic-retire-z")
	publishGlobalSource(t, p, tx, old.Truncate(time.Hour))
	publishGlobalSource(t, p, tx, newer.Truncate(time.Hour))
}

func prepareRetirementStage(t *testing.T, p *projectionFixture, tx pgx.Tx, day time.Time) {
	t.Helper()
	if _, err := tx.Exec(context.Background(), `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',$2)`, p.org, day); err != nil {
		t.Fatal(err)
	}
	claimConversationFoldLease(t, p, tx)
}

func TestConversationGlobalRetirementStageDerivesBothViewsIncludingCorrelationOnlyMoves(t *testing.T) {
	p, _ := newConversationRetirementStageFixture(t)
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(-72 * time.Hour)
	prepareFixtureFactDay(t, p.admin, day)
	prepareFixtureFactDay(t, p.admin, day.Add(24*time.Hour))
	tx := beginConversationRawStateWork(t, p)
	seedRetirementSource(t, p, tx, day)
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	prepareRetirementStage(t, p, tx, day)
	keys := []map[string]any{}
	for _, key := range []string{"conv:synthetic-retire-gone", "conv:synthetic-retire-keep", "conv:synthetic-retire-a", "corr:synthetic-retire-alias", "corr:synthetic-retire-no-opening"} {
		keys = append(keys, retirementStageKey(p, key))
	}
	if applied := stageRetirementKeys(t, p, tx, keys...); applied != 4 {
		t.Fatal("staging omitted an opening or invented an absent alias", applied)
	}
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	assertGlobalSourceOracle(t, p, tx, 1, &day)
	if applied := stageRetirementKeys(t, p, tx, keys...); applied != 4 {
		t.Fatal("staging retry changed key membership", applied)
	}
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	assertGlobalSourceOracle(t, p, tx, 1, &day)
	// A live publisher may already have staged a key before the retirement
	// cursor reaches it; subtracting the day a second time would lose a member.
	seedGlobalSource(t, p, tx, 7, day.Add(25*time.Hour+time.Minute), "response", "", "synthetic-retire-keep")
	publishGlobalSource(t, p, tx, day.Add(25*time.Hour))
	stageRetirementKeys(t, p, tx, retirementStageKey(p, "conv:synthetic-retire-keep"))
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	assertGlobalSourceOracle(t, p, tx, 1, &day)
}

func TestConversationGlobalRetirementStageLateCanonicalFailureRollsBackWholeBatch(t *testing.T) {
	p, _ := newConversationRetirementStageFixture(t)
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(-72 * time.Hour)
	prepareFixtureFactDay(t, p.admin, day)
	prepareFixtureFactDay(t, p.admin, day.Add(24*time.Hour))
	tx := beginConversationRawStateWork(t, p)
	seedRetirementSource(t, p, tx, day)
	prepareRetirementStage(t, p, tx, day)
	ctx := context.Background()
	if _, err := tx.Exec(ctx, `CREATE FUNCTION public.synthetic_retirement_stage_fail() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'synthetic private retirement key'; END $f$;
 CREATE TRIGGER synthetic_retirement_stage_fail AFTER INSERT ON public.readmodel_conversation_global_stage FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_retirement_stage_fail(); SAVEPOINT retirement_stage_retry`); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal([]map[string]any{retirementStageKey(p, "conv:synthetic-retire-gone"), retirementStageKey(p, "corr:synthetic-retire-alias")})
	_, err := tx.Exec(ctx, `SELECT public.stage_conversation_global_retirement_keys($1,$2,$3::jsonb)`, p.org, conversationFoldLease, string(data))
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "P0001" || failure.Message != "private global conversation retirement staging failed" {
		t.Fatal("late stage failure leaked a private key", err)
	}
	if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT retirement_stage_retry; RELEASE SAVEPOINT retirement_stage_retry`); err != nil {
		t.Fatal(err)
	}
	var flagged, stages int
	if err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND staged_generation IS NOT NULL),
 (SELECT count(*) FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1)+(SELECT count(*) FROM public.readmodel_conversation_global_stage WHERE organization_id=$1)`, p.org).Scan(&flagged, &stages); err != nil || flagged != 0 || stages != 0 {
		t.Fatal("failed batch retained a raw anchor or stage", flagged, stages, err)
	}
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	if _, err = tx.Exec(ctx, `DROP TRIGGER synthetic_retirement_stage_fail ON public.readmodel_conversation_global_stage; DROP FUNCTION public.synthetic_retirement_stage_fail()`); err != nil {
		t.Fatal(err)
	}
	stageRetirementKeys(t, p, tx, retirementStageKey(p, "conv:synthetic-retire-gone"), retirementStageKey(p, "corr:synthetic-retire-alias"))
	assertCanonicalMatchesRawMembers(t, p, tx, 1)
}

func TestConversationGlobalRetirementStageRefusesRolesLeasesMalformedKeysAndMissingCoverage(t *testing.T) {
	p, pool := newConversationRetirementStageFixture(t)
	ctx := context.Background()
	data, _ := json.Marshal([]map[string]any{retirementStageKey(p, "conv:synthetic-retire")})
	for _, principal := range []*pgxpool.Pool{p.a.db, pool} {
		tx, err := tenantTx(ctx, principal, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, `SELECT public.stage_conversation_global_retirement_keys($1,$2,$3::jsonb)`, p.org, conversationFoldLease, string(data))
		rollbackReadmodelWork(tx)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "42501" {
			t.Fatal("restricted role acquired retention mutation authority", err)
		}
	}
	tx := beginConversationRawStateWork(t, p)
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(-72 * time.Hour)
	prepareRetirementStage(t, p, tx, day)
	expectFailure := func(payload, token, code string) {
		t.Helper()
		if _, err := tx.Exec(ctx, `SAVEPOINT invalid_retirement_key`); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Exec(ctx, `SELECT public.stage_conversation_global_retirement_keys($1,$2,$3::jsonb)`, p.org, token, payload)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code {
			t.Fatal("retirement staging accepted an invalid request", code, err)
		}
		if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT invalid_retirement_key; RELEASE SAVEPOINT invalid_retirement_key`); err != nil {
			t.Fatal(err)
		}
	}
	for _, payload := range []string{`[]`, `{}`, `["image"]`, `[null]`, `[{"device_id":{}}]`, string(append(append([]byte{'['}, data[1:len(data)-1]...), append([]byte{','}, data[1:]...)...))} {
		expectFailure(payload, conversationFoldLease, "22023")
	}
	expectFailure(string(data), "4c410000-0000-4000-8000-000000000999", "55000")
	if _, err := tx.Exec(ctx, `UPDATE public.conversation_global_retirement_intent SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	expectFailure(string(data), conversationFoldLease, "55000")
	claimConversationFoldLease(t, p, tx)
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_starts(organization_id,device_id,bucket_start,source,tool,provider,initial_key,first_at,has_messages) VALUES($1,$2,$3,'browser','chrome','chatgpt.com','conv:synthetic-retire',$3,true)`, p.org, p.device, day); err != nil {
		t.Fatal(err)
	}
	expectFailure(string(data), conversationFoldLease, "55000")
}

func TestConversationGlobalRetirementStageRefusesUncoordinatedAndCorruptPriorViews(t *testing.T) {
	p, _ := newConversationRetirementStageFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(-72 * time.Hour)
	prepareFixtureFactDay(t, p.admin, day)
	prepareFixtureFactDay(t, p.admin, day.Add(24*time.Hour))
	tx := beginConversationRawStateWork(t, p)
	seedRetirementSource(t, p, tx, day)
	data, _ := json.Marshal([]map[string]any{retirementStageKey(p, "conv:synthetic-retire-gone")})
	expect := func(mutation, code string) {
		t.Helper()
		if _, err := tx.Exec(ctx, `SAVEPOINT invalid_retirement_prior`); err != nil {
			t.Fatal(err)
		}
		if mutation != "" {
			if _, err := tx.Exec(ctx, mutation); err != nil {
				t.Fatal(err)
			}
		}
		_, err := tx.Exec(ctx, `SELECT public.stage_conversation_global_retirement_keys($1,$2,$3::jsonb)`, p.org, conversationFoldLease, string(data))
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code || failure.Message != "private global conversation retirement staging failed" {
			t.Fatal("retirement accepted an uncoordinated or corrupt view", code, err)
		}
		if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT invalid_retirement_prior; RELEASE SAVEPOINT invalid_retirement_prior`); err != nil {
			t.Fatal(err)
		}
	}
	expect("", "55000")
	prepareRetirementStage(t, p, tx, day)
	stageRetirementKeys(t, p, tx, retirementStageKey(p, "conv:synthetic-retire-gone"))
	for _, mutation := range []string{
		`DELETE FROM public.readmodel_conversation_raw_stage WHERE side=1`,
		`DELETE FROM public.readmodel_conversation_raw_stage WHERE side=0`,
		`UPDATE public.readmodel_conversation_raw SET staged_generation=18 WHERE staged_generation=17`,
		`UPDATE public.readmodel_conversation_global_epoch SET phase='committed'`,
	} {
		expect(mutation, "55000")
	}
	expect(`SELECT set_config('milvago.organization_id','4c420000-0000-4000-8000-000000000999',true)`, "42501")
	assertGlobalSourceOracle(t, p, tx, 0, nil)
}

func TestConversationGlobalRetirementStageIncludesEveryHourAndExcludesAdjacentScopes(t *testing.T) {
	p, _ := newConversationRetirementStageFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096)
	first := day.Add(-time.Microsecond)
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_starts(organization_id,device_id,bucket_start,source,tool,provider,initial_key,first_at,has_messages)
 SELECT $1,$2,$3::timestamptz+n*interval '1 hour','browser','chrome','chatgpt.com','conv:synthetic-full-day',
 $3::timestamptz+n*interval '1 hour'+CASE WHEN n%2=0 THEN interval '0' ELSE interval '1 hour'-interval '1 microsecond' END,n%2=0
 FROM generate_series(-1,24)n;
 INSERT INTO public.readmodel_conversation_starts(organization_id,device_id,bucket_start,source,tool,provider,initial_key,first_at,has_messages)
 VALUES($1,$2,$3,'browser','brave','chatgpt.com','conv:synthetic-full-day',$3,true),
 ($1,$2,$3,'browser','edge','chatgpt.com','conv:synthetic-full-day',$3,true),
 ($1,$2,$3,'browser','chrome','chatgpt.com','conv:synthetic-full-day-next',$3,true)`, pgx.QueryExecModeSimpleProtocol, p.org, p.device, day); err != nil {
		t.Fatal(err)
	}
	applyConversationGlobalStates(t, p, tx, conversationRawInput(p, "conv:synthetic-full-day", "conv:synthetic-full-day", first, 26, 13))
	prepareRetirementStage(t, p, tx, day)
	for range 2 {
		stageRetirementKeys(t, p, tx, retirementStageKey(p, "conv:synthetic-full-day"))
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(first_at=$3 AND
 CASE WHEN side=0 THEN head_count=26 AND message_head_count=13 ELSE head_count=2 AND message_head_count=1 END)
 FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1 AND device_id=$2 AND tool='chrome' AND initial_key='conv:synthetic-full-day'`, p.org, p.device, first).Scan(&valid); err != nil || !valid {
			t.Fatal("retirement did not subtract exactly the complete UTC day", valid, err)
		}
	}
}

func TestConversationGlobalRetirementStageBoundsKeysAndCalendarReads(t *testing.T) {
	p, _ := newConversationRetirementStageFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096)
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_starts(organization_id,device_id,bucket_start,source,tool,provider,initial_key,first_at,has_messages)
 SELECT $1,$2,$3::timestamptz+n*interval '24 hours','browser','chrome','chatgpt.com','conv:synthetic-stage-calendar',$3::timestamptz+n*interval '24 hours',true FROM generate_series(0,1094) n`, p.org, p.device, day); err != nil {
		t.Fatal(err)
	}
	applyConversationGlobalStates(t, p, tx, conversationRawInput(p, "conv:synthetic-stage-calendar", "conv:synthetic-stage-calendar", day, 1095, 1095))
	prepareRetirementStage(t, p, tx, day)
	var before, after int64
	countReads := `SELECT coalesce(sum(s.idx_tup_fetch+s.seq_tup_read),0)::bigint FROM pg_stat_xact_user_tables s WHERE s.relname LIKE 'readmodel_conversation_%'`
	if err := tx.QueryRow(ctx, countReads).Scan(&before); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	stageRetirementKeys(t, p, tx, retirementStageKey(p, "conv:synthetic-stage-calendar"))
	if err := tx.QueryRow(ctx, countReads).Scan(&after); err != nil || after-before > 512 {
		t.Fatal("retirement staging walked all retained hourly heads", after-before, err)
	}
	var heads int64
	if err := tx.QueryRow(ctx, `SELECT head_count FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1 AND device_id=$2 AND initial_key='conv:synthetic-stage-calendar' AND side=1`, p.org, p.device).Scan(&heads); err != nil || heads != 1094 {
		t.Fatal("retirement lost more than its one physical day", heads, err)
	}
	t.Logf("retirement_key_calendar_days=1095 read_tuples=%d elapsed=%s logical_heads_not_physical_history=true", after-before, time.Since(started))
	keys := make([]map[string]any, 65)
	for n := range keys {
		keys[n] = retirementStageKey(p, fmt.Sprintf("conv:synthetic-bound-%d", n))
	}
	data, _ := json.Marshal(keys)
	if _, err := tx.Exec(ctx, `SAVEPOINT overbound_retirement`); err != nil {
		t.Fatal(err)
	}
	_, err := tx.Exec(ctx, `SELECT public.stage_conversation_global_retirement_keys($1,$2,$3::jsonb)`, p.org, conversationFoldLease, string(data))
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "22023" {
		t.Fatal("retirement accepted 65 keys", err)
	}
	if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT overbound_retirement; RELEASE SAVEPOINT overbound_retirement`); err != nil {
		t.Fatal(err)
	}
}
