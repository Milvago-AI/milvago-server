package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type conversationRawStateDelta struct {
	DeviceID         string `json:"device_id"`
	Source           string `json:"source"`
	Tool             string `json:"tool"`
	Provider         string `json:"provider"`
	Key              string `json:"canonical_key"`
	Side             int16  `json:"side"`
	Raw              int64  `json:"raw_delta"`
	Messages         int64  `json:"message_delta"`
	Previous         int64  `json:"previous_members"`
	PreviousMessages int64  `json:"previous_messages"`
}

type conversationRawStateResult struct {
	Phase      string                      `json:"phase"`
	Generation *int64                      `json:"generation"`
	Deltas     []conversationRawStateDelta `json:"deltas"`
}

type conversationRawDeltaKey struct {
	key  string
	side int16
}

func newConversationGlobalRawStateFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newConversationGlobalStorageFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationGlobalRawState(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := p.admin.Exec(ctx, `DROP FUNCTION IF EXISTS public.stage_conversation_global_raw_states(uuid,jsonb),public.stage_conversation_global_raw_states_core(uuid,jsonb),public.try_conversation_global_devices(uuid,uuid[],integer),public.try_conversation_global_scope(uuid,boolean),public.conversation_global_locks_held(uuid,uuid[]),public.lock_conversation_global_retirement(uuid),public.request_conversation_global_retirement(uuid,uuid),public.release_conversation_global_retirement(uuid,uuid); DROP TABLE IF EXISTS public.conversation_global_retirement_intent`); err != nil {
			t.Error("raw state fixture cleanup failed", err)
		}
	})
	return p, pool
}

func beginConversationRawStateWork(t *testing.T, p *projectionFixture) pgx.Tx {
	t.Helper()
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rollbackReadmodelWork(tx) })
	if err = boundStorageTransaction(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var held bool
	if err = tx.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal("raw scope coordinator missing", held, err)
	}
	var device string
	if err = tx.QueryRow(ctx, `SELECT id::text FROM public.readmodel_lock_devices($1,ARRAY[$2::uuid],true) d(id)`, p.org, p.device).Scan(&device); err != nil || device != p.device {
		t.Fatal("native raw-state device pin missing", err)
	}
	if err = tx.QueryRow(ctx, `SELECT id::text FROM public.try_conversation_global_devices($1,ARRAY[$2::uuid],1) d(id)`, p.org, p.device).Scan(&device); err != nil || device != p.device {
		t.Fatal("raw device coordinator missing", err)
	}
	return tx
}

func setConversationRawSide(record map[string]any, side, key string, at time.Time, heads, messages int64) {
	record[side+"_head_count"] = heads
	record[side+"_message_head_count"] = messages
	if heads == 0 {
		record[side+"_normalized_key"] = nil
		record[side+"_first_at"] = nil
	} else {
		record[side+"_normalized_key"] = key
		record[side+"_first_at"] = at.UTC().Truncate(time.Microsecond)
	}
}

func conversationRawInput(p *projectionFixture, key, normalized string, at time.Time, heads, messages int64) map[string]any {
	record := map[string]any{"device_id": p.device, "source": "browser", "tool": "chrome", "provider": "chatgpt.com", "initial_key": key}
	setConversationRawSide(record, "old", normalized, at, heads, messages)
	setConversationRawSide(record, "new", normalized, at, heads, messages)
	return record
}

func conversationRawJSON(t *testing.T, records ...map[string]any) []byte {
	t.Helper()
	if records == nil {
		records = []map[string]any{}
	}
	raw, err := json.Marshal(records)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func applyConversationRawStates(t *testing.T, p *projectionFixture, tx pgx.Tx, records ...map[string]any) conversationRawStateResult {
	t.Helper()
	var raw []byte
	if err := tx.QueryRow(context.Background(), `SELECT public.stage_conversation_global_raw_states($1,$2::jsonb)`, p.org, conversationRawJSON(t, records...)).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var result conversationRawStateResult
	if len(raw) > 8388608 || json.Unmarshal(raw, &result) != nil {
		t.Fatal("invalid or unbounded raw-state delta envelope")
	}
	return result
}

func assertConversationRawDeltas(t *testing.T, p *projectionFixture, result conversationRawStateResult, want map[conversationRawDeltaKey][4]int64) {
	t.Helper()
	got := map[conversationRawDeltaKey][4]int64{}
	for _, delta := range result.Deltas {
		if delta.DeviceID != p.device || delta.Source != "browser" || delta.Tool != "chrome" || delta.Provider != "chatgpt.com" {
			t.Fatal("raw deltas lost their complete scope")
		}
		key := conversationRawDeltaKey{delta.Key, delta.Side}
		if _, exists := got[key]; exists {
			t.Fatal("raw-state deltas were not grouped")
		}
		got[key] = [4]int64{delta.Raw, delta.Messages, delta.Previous, delta.PreviousMessages}
	}
	if !maps.Equal(got, want) {
		t.Fatal("raw-state canonical contributions changed", got, want)
	}
}

func TestConversationGlobalRawStateMaintainsOrdinaryKeysAndExactContributions(t *testing.T) {
	p, _ := newConversationGlobalRawStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	at := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Microsecond)
	record := conversationRawInput(p, "corr:synthetic-raw", "conv:synthetic-a", at, 2, 1)
	first := applyConversationRawStates(t, p, tx, record)
	if first.Phase != "idle" || first.Generation != nil {
		t.Fatal("ordinary raw state invented a retirement epoch")
	}
	assertConversationRawDeltas(t, p, first, map[conversationRawDeltaKey][4]int64{{"conv:synthetic-a", 0}: {1, 1, 0, 0}})
	var before, after string
	const stamp = `SELECT tableoid::text||'/'||ctid::text||'/'||xmin::text||'/'||xmax::text FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND initial_key='corr:synthetic-raw'`
	if err := tx.QueryRow(context.Background(), stamp, p.org).Scan(&before); err != nil {
		t.Fatal(err)
	}
	assertConversationRawDeltas(t, p, applyConversationRawStates(t, p, tx, record), map[conversationRawDeltaKey][4]int64{{"conv:synthetic-a", 0}: {0, 0, 1, 1}})
	if err := tx.QueryRow(context.Background(), stamp, p.org).Scan(&after); err != nil || after != before {
		t.Fatal("identical ordinary raw state rewrote or locked its tuple", err)
	}
	setConversationRawSide(record, "old", "conv:synthetic-b", at.Add(time.Hour), 3, 0)
	setConversationRawSide(record, "new", "conv:synthetic-b", at.Add(time.Hour), 3, 0)
	assertConversationRawDeltas(t, p, applyConversationRawStates(t, p, tx, record), map[conversationRawDeltaKey][4]int64{{"conv:synthetic-a", 0}: {-1, -1, 1, 1}, {"conv:synthetic-b", 0}: {1, 0, 0, 0}})
	setConversationRawSide(record, "old", "", at, 0, 0)
	setConversationRawSide(record, "new", "", at, 0, 0)
	assertConversationRawDeltas(t, p, applyConversationRawStates(t, p, tx, record), map[conversationRawDeltaKey][4]int64{{"conv:synthetic-b", 0}: {-1, 0, 1, 0}})
	var count int
	if err := tx.QueryRow(context.Background(), `SELECT count(*) FROM public.readmodel_conversation_raw WHERE organization_id=$1`, p.org).Scan(&count); err != nil || count != 0 {
		t.Fatal("zero ordinary state retained a raw key", count, err)
	}
}

func TestConversationGlobalRawStatePreparesBothSidesAndFreezesCommittedOld(t *testing.T) {
	p, _ := newConversationGlobalRawStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	at := time.Now().UTC().Add(-72 * time.Hour).Truncate(time.Microsecond)
	record := conversationRawInput(p, "corr:synthetic-staged", "conv:synthetic-a", at, 3, 1)
	applyConversationRawStates(t, p, tx, record)
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',date_trunc('day',$2::timestamptz,'UTC'))`, p.org, at); err != nil {
		t.Fatal(err)
	}
	setConversationRawSide(record, "new", "conv:synthetic-b", at.Add(24*time.Hour), 2, 1)
	first := applyConversationRawStates(t, p, tx, record)
	if first.Phase != "preparing" || first.Generation == nil || *first.Generation != 17 {
		t.Fatal("raw stage lost active generation")
	}
	assertConversationRawDeltas(t, p, first, map[conversationRawDeltaKey][4]int64{{"conv:synthetic-a", 0}: {0, 0, 1, 1}, {"conv:synthetic-a", 1}: {-1, -1, 1, 1}, {"conv:synthetic-b", 1}: {1, 1, 0, 0}})
	assertConversationRawDeltas(t, p, applyConversationRawStates(t, p, tx, record), map[conversationRawDeltaKey][4]int64{{"conv:synthetic-a", 0}: {0, 0, 1, 1}, {"conv:synthetic-b", 1}: {0, 0, 1, 1}})
	if _, err := tx.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='committed' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	setConversationRawSide(record, "old", "conv:synthetic-ignored", at, 1, 0)
	setConversationRawSide(record, "new", "conv:synthetic-b", at.Add(24*time.Hour), 4, 2)
	result := applyConversationRawStates(t, p, tx, record)
	assertConversationRawDeltas(t, p, result, map[conversationRawDeltaKey][4]int64{{"conv:synthetic-b", 1}: {0, 0, 1, 1}})
	var key string
	var heads, messages int64
	if err := tx.QueryRow(ctx, `SELECT normalized_key,head_count,message_head_count FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1 AND side=0`, p.org).Scan(&key, &heads, &messages); err != nil || key != "conv:synthetic-a" || heads != 3 || messages != 1 {
		t.Fatal("committed publication changed frozen old state", key, heads, messages, err)
	}
	if err := tx.QueryRow(ctx, `SELECT normalized_key,head_count,message_head_count FROM public.conversation_global_raw_rows($1,$2,'browser','chrome','chatgpt.com',ARRAY['corr:synthetic-staged'])`, p.org, p.device).Scan(&key, &heads, &messages); err != nil || key != "conv:synthetic-b" || heads != 4 || messages != 2 {
		t.Fatal("committed active raw state did not change", key, heads, messages, err)
	}
}

func TestConversationGlobalRawStateSeesPreviousInvocationWithinOneStatement(t *testing.T) {
	p, _ := newConversationGlobalRawStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	record := conversationRawInput(p, "event:synthetic-statement", "event:synthetic-statement", time.Now().UTC(), 1, 1)
	var left, right []byte
	if err := tx.QueryRow(context.Background(), `SELECT public.stage_conversation_global_raw_states($1,$2::jsonb),public.stage_conversation_global_raw_states($1,$2::jsonb)`, p.org, conversationRawJSON(t, record)).Scan(&left, &right); err != nil {
		t.Fatal(err)
	}
	var total, previous int64
	for _, raw := range [][]byte{left, right} {
		var result conversationRawStateResult
		if json.Unmarshal(raw, &result) != nil || len(result.Deltas) != 1 {
			t.Fatal("invalid repeated-invocation envelope")
		}
		total += result.Deltas[0].Raw
		previous += result.Deltas[0].Previous
	}
	if total != 1 || previous != 1 {
		t.Fatal("same-statement invocation double counted a raw member", total, previous)
	}
}

func TestConversationGlobalRawStateRollsBackLateStageFailure(t *testing.T) {
	p, _ := newConversationGlobalRawStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	at := time.Now().UTC().Add(-48 * time.Hour)
	record := conversationRawInput(p, "corr:synthetic-rollback", "conv:synthetic-rollback", at, 2, 1)
	applyConversationRawStates(t, p, tx, record)
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',date_trunc('day',$2::timestamptz,'UTC'))`, p.org, at); err != nil {
		t.Fatal(err)
	}
	setConversationRawSide(record, "new", "conv:synthetic-rollback", at.Add(24*time.Hour), 1, 1)
	if _, err := tx.Exec(ctx, `CREATE FUNCTION public.synthetic_global_raw_fail() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'synthetic late failure'; END $f$;
 CREATE TRIGGER synthetic_global_raw_fail AFTER INSERT ON public.readmodel_conversation_raw_stage FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_global_raw_fail();
 SAVEPOINT synthetic_raw_retry`); err != nil {
		t.Fatal(err)
	}
	_, err := tx.Exec(ctx, `SELECT public.stage_conversation_global_raw_states($1,$2::jsonb)`, p.org, conversationRawJSON(t, record))
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "P0001" || strings.Contains(failure.Message, "synthetic-rollback") {
		t.Fatal("late raw-stage failure was not fixed-message and atomic", err)
	}
	if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_raw_retry; RELEASE SAVEPOINT synthetic_raw_retry`); err != nil {
		t.Fatal(err)
	}
	var unchanged bool
	if err = tx.QueryRow(ctx, `SELECT staged_generation IS NULL AND NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1) FROM public.readmodel_conversation_raw WHERE organization_id=$1`, p.org).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("late stage failure left partial raw publication", unchanged, err)
	}
	if _, err = tx.Exec(ctx, `DROP TRIGGER synthetic_global_raw_fail ON public.readmodel_conversation_raw_stage; DROP FUNCTION public.synthetic_global_raw_fail()`); err != nil {
		t.Fatal(err)
	}
	applyConversationRawStates(t, p, tx, record)
}

func TestConversationGlobalRawStateRejectsMalformedAndOversizedRecords(t *testing.T) {
	p, _ := newConversationGlobalRawStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	valid := conversationRawInput(p, "corr:synthetic-invalid", "conv:synthetic-invalid", time.Now().UTC(), 1, 1)
	cases := []struct {
		raw  []byte
		code string
	}{
		{[]byte(`{}`), "22023"}, {[]byte(`[1]`), "22023"},
		{conversationRawJSON(t, valid, valid), "22023"},
	}
	for _, mutation := range []struct {
		field string
		value any
		code  string
	}{
		{"tool", map[string]any{"image": "synthetic"}, "22023"},
		{"old_first_at", "data:image/png;base64,synthetic", "22007"},
		{"old_first_at", "infinity", "22023"},
		{"old_head_count", -1, "22023"},
		{"old_message_head_count", 2, "22023"},
		{"old_head_count", nil, "22023"},
		{"source", "unsupported", "22023"},
		{"provider", "synthetic.invalid", "22023"},
		{"old_normalized_key", "event:synthetic-invalid", "22023"},
		{"initial_key", "conv:synthetic-wrong-identity", "22023"},
		{"tool", strings.Repeat("x", 1025), "22023"},
		{"initial_key", "corr:" + strings.Repeat("x", 4096), "22023"},
		{"unexpected_field", true, "22023"},
	} {
		record := maps.Clone(valid)
		record[mutation.field] = mutation.value
		cases = append(cases, struct {
			raw  []byte
			code string
		}{conversationRawJSON(t, record), mutation.code})
	}
	tooMany := make([]map[string]any, 65)
	for n := range tooMany {
		tooMany[n] = valid
	}
	cases = append(cases, struct {
		raw  []byte
		code string
	}{conversationRawJSON(t, tooMany...), "22023"})
	oversized := maps.Clone(valid)
	oversized["tool"] = strings.Repeat("x", 1048576)
	cases = append(cases, struct {
		raw  []byte
		code string
	}{conversationRawJSON(t, oversized), "22023"})
	for n, attempt := range cases {
		if _, err := tx.Exec(ctx, `SAVEPOINT synthetic_raw_invalid`); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Exec(ctx, `SELECT public.stage_conversation_global_raw_states($1,$2::jsonb)`, p.org, attempt.raw)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != attempt.code || failure.Message != "private global conversation raw state failed" {
			t.Fatal("raw state accepted or disclosed a malformed record", n, attempt.code, err)
		}
		if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_raw_invalid; RELEASE SAVEPOINT synthetic_raw_invalid`); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_conversation_raw WHERE organization_id=$1`, p.org).Scan(&count); err != nil || count != 0 {
		t.Fatal("malformed raw inputs left writes", count, err)
	}
}

func TestConversationGlobalRawStateKeepsSixtyFourMembersDistinctFromHeadCounts(t *testing.T) {
	p, _ := newConversationGlobalRawStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	at := time.Now().UTC().Add(-48 * time.Hour)
	records := make([]map[string]any, 64)
	for n := range records {
		records[n] = conversationRawInput(p, fmt.Sprintf("corr:synthetic-many-%03d", n), "conv:synthetic-many", at, 2, 1)
	}
	assertConversationRawDeltas(t, p, applyConversationRawStates(t, p, tx, records...), map[conversationRawDeltaKey][4]int64{{"conv:synthetic-many", 0}: {64, 64, 0, 0}})
	assertConversationRawDeltas(t, p, applyConversationRawStates(t, p, tx, records...), map[conversationRawDeltaKey][4]int64{{"conv:synthetic-many", 0}: {0, 0, 64, 64}})
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',date_trunc('day',$2::timestamptz,'UTC'))`, p.org, at); err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		setConversationRawSide(record, "new", "", at, 0, 0)
	}
	assertConversationRawDeltas(t, p, applyConversationRawStates(t, p, tx, records...), map[conversationRawDeltaKey][4]int64{{"conv:synthetic-many", 0}: {0, 0, 64, 64}, {"conv:synthetic-many", 1}: {-64, -64, 64, 64}})
	var before, after []byte
	const stamps = `SELECT jsonb_agg(tableoid::text||'/'||ctid::text||'/'||xmin::text||'/'||xmax::text ORDER BY initial_key,generation,side) FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1`
	if err := tx.QueryRow(ctx, stamps, p.org).Scan(&before); err != nil {
		t.Fatal(err)
	}
	assertConversationRawDeltas(t, p, applyConversationRawStates(t, p, tx, records...), map[conversationRawDeltaKey][4]int64{{"conv:synthetic-many", 0}: {0, 0, 64, 64}})
	if err := tx.QueryRow(ctx, stamps, p.org).Scan(&after); err != nil || string(before) != string(after) {
		t.Fatal("repeated staging rewrote unchanged version tuples", err)
	}
	phantom := conversationRawInput(p, "corr:synthetic-empty", "", at, 0, 0)
	if len(applyConversationRawStates(t, p, tx, phantom).Deltas) != 0 {
		t.Fatal("never-initialized empty key created canonical deltas")
	}
	var roots, stages int
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_conversation_raw WHERE organization_id=$1),(SELECT count(*) FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1)`, p.org).Scan(&roots, &stages); err != nil || roots != 64 || stages != 128 {
		t.Fatal("bounded staging lost a side or created a phantom anchor", roots, stages, err)
	}
}

func TestConversationGlobalRawStateRefusesIncompleteOrForeignGeneration(t *testing.T) {
	p, _ := newConversationGlobalRawStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	at := time.Now().UTC().Add(-48 * time.Hour)
	record := conversationRawInput(p, "corr:synthetic-corrupt", "conv:synthetic-corrupt", at, 2, 1)
	applyConversationRawStates(t, p, tx, record)
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',date_trunc('day',$2::timestamptz,'UTC'))`, p.org, at); err != nil {
		t.Fatal(err)
	}
	setConversationRawSide(record, "new", "conv:synthetic-corrupt", at.Add(24*time.Hour), 1, 1)
	applyConversationRawStates(t, p, tx, record)
	for _, mutation := range []string{
		`DELETE FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1`,
		`UPDATE public.readmodel_conversation_global_epoch SET generation=18 WHERE organization_id=$1`,
		`DELETE FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1 AND side=0`,
		`DELETE FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1 AND side=1`,
		`UPDATE public.readmodel_conversation_raw SET staged_generation=NULL WHERE organization_id=$1`,
		`INSERT INTO public.readmodel_conversation_raw_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,normalized_key,first_at,head_count,message_head_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,18,side,normalized_key,first_at,head_count,message_head_count FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1 AND side=0`,
	} {
		if _, err := tx.Exec(ctx, `SAVEPOINT synthetic_raw_corrupt`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, mutation, p.org); err != nil {
			t.Fatal(err)
		}
		probe := maps.Clone(record)
		if strings.Contains(mutation, "DELETE FROM public.readmodel_conversation_global_epoch") {
			setConversationRawSide(probe, "new", "conv:synthetic-corrupt", at, 2, 1)
		}
		_, err := tx.Exec(ctx, `SELECT public.stage_conversation_global_raw_states($1,$2::jsonb)`, p.org, conversationRawJSON(t, probe))
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "55000" {
			t.Fatal("raw writer repaired an incomplete generation silently", err)
		}
		if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_raw_corrupt; RELEASE SAVEPOINT synthetic_raw_corrupt`); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConversationGlobalRawStateRequiresOwnerScopeAndHeldCoordination(t *testing.T) {
	p, projector := newConversationGlobalRawStateFixture(t)
	ctx := context.Background()
	record := conversationRawInput(p, "corr:synthetic-authority", "conv:synthetic-authority", time.Now().UTC(), 1, 1)
	for _, attempt := range []struct {
		pool         *pgxpool.Pool
		tenant, code string
		parent       bool
	}{
		{p.a.db, "$1", "42501", false}, {projector, "$1", "42501", false},
		{p.admin, "'4c420000-0000-4000-8000-000000000999'::uuid", "42501", false},
		{p.admin, "$1", "55000", false}, {p.admin, "$1", "55000", true},
	} {
		tx, err := tenantTx(ctx, attempt.pool, p.org)
		if err != nil {
			t.Fatal(err)
		}
		if attempt.parent {
			var held bool
			if err = tx.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || !held {
				rollbackReadmodelWork(tx)
				t.Fatal(err)
			}
		}
		_, err = tx.Exec(ctx, `SELECT public.stage_conversation_global_raw_states(`+attempt.tenant+`,$2::jsonb) WHERE $1::uuid IS NOT NULL`, p.org, conversationRawJSON(t, record))
		rollbackReadmodelWork(tx)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != attempt.code {
			t.Fatal("raw writer accepted missing scope or coordination", attempt.code, err)
		}
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.stage_conversation_global_raw_states(uuid,jsonb) TO PUBLIC`); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationGlobalRawState(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("known raw authority repair failed", err)
	}
	if _, err = tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.stage_conversation_global_raw_states(uuid,jsonb) TO pg_read_all_stats`); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationGlobalRawState(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("raw initializer certified unexpected authority")
	}
}

func TestConversationGlobalRawStateEnforcesOneDaySubsetAndNewMinimum(t *testing.T) {
	p, _ := newConversationGlobalRawStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-48 * time.Hour)
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',date_trunc('day',$2::timestamptz,'UTC'))`, p.org, at); err != nil {
		t.Fatal(err)
	}
	valid := conversationRawInput(p, "corr:synthetic-day-bound", "conv:synthetic-day-bound", at, 2, 1)
	setConversationRawSide(valid, "new", "conv:synthetic-day-bound", at.Add(24*time.Hour), 1, 1)
	for n, mutate := range []func(map[string]any){
		func(r map[string]any) { r["new_first_at"] = at },
		func(r map[string]any) { r["new_first_at"] = at.Add(-24 * time.Hour) },
		func(r map[string]any) { r["old_head_count"] = int64(30) },
		func(r map[string]any) { r["new_head_count"] = int64(3) },
		func(r map[string]any) { r["old_message_head_count"] = int64(2); r["new_message_head_count"] = int64(0) },
		func(r map[string]any) {
			r["old_head_count"] = int64(9223372036854775807)
			r["new_head_count"] = int64(-9223372036854775808)
		},
	} {
		record := maps.Clone(valid)
		mutate(record)
		if _, err := tx.Exec(ctx, `SAVEPOINT synthetic_raw_subset`); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Exec(ctx, `SELECT public.stage_conversation_global_raw_states($1,$2::jsonb)`, p.org, conversationRawJSON(t, record))
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "22023" {
			t.Fatal("raw writer accepted an impossible one-day subset", n, err)
		}
		if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_raw_subset; RELEASE SAVEPOINT synthetic_raw_subset`); err != nil {
			t.Fatal(err)
		}
	}
	empty := applyConversationRawStates(t, p, tx)
	if empty.Phase != "preparing" || empty.Generation == nil || *empty.Generation != 17 || len(empty.Deltas) != 0 {
		t.Fatal("empty batch lost current epoch or invented deltas")
	}
	setConversationRawSide(valid, "old", "conv:synthetic-day-bound", at, 25, 24)
	setConversationRawSide(valid, "new", "conv:synthetic-day-bound", at.Add(24*time.Hour), 1, 0)
	assertConversationRawDeltas(t, p, applyConversationRawStates(t, p, tx, valid), map[conversationRawDeltaKey][4]int64{{"conv:synthetic-day-bound", 0}: {1, 1, 0, 0}, {"conv:synthetic-day-bound", 1}: {1, 0, 0, 0}})
}
