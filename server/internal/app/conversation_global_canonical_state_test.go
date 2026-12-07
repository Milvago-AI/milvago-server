package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newConversationGlobalCanonicalStateFixture(t *testing.T) *projectionFixture {
	t.Helper()
	p, _ := newConversationGlobalCanonicalStatePoolFixture(t)
	return p
}

func newConversationGlobalCanonicalStatePoolFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newConversationGlobalRawStateFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationGlobalCanonicalState(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := p.admin.Exec(ctx, `DROP FUNCTION IF EXISTS public.apply_conversation_global_states(uuid,jsonb),public.apply_conversation_global_states_core(uuid,jsonb),public.apply_conversation_global_canonical_deltas(uuid,jsonb),public.apply_conversation_global_canonical_deltas_core(uuid,jsonb)`); err != nil {
			t.Error("canonical state fixture cleanup failed", err)
		}
	})
	return p, pool
}

func applyConversationGlobalStates(t *testing.T, p *projectionFixture, tx pgx.Tx, records ...map[string]any) {
	t.Helper()
	if _, err := tx.Exec(context.Background(), `SELECT public.apply_conversation_global_states($1,$2::jsonb)`, p.org, conversationRawJSON(t, records...)); err != nil {
		t.Fatal(err)
	}
}

type conversationCanonicalValue struct {
	first         time.Time
	raw, messages int64
}

func assertCanonicalMatchesRawMembers(t *testing.T, p *projectionFixture, tx pgx.Tx, side int16) map[string]conversationCanonicalValue {
	t.Helper()
	ctx := context.Background()
	queries := []string{
		`WITH members AS (
 SELECT normalized_key,first_at,message_head_count>0 AS message FROM public.readmodel_conversation_raw
 WHERE organization_id=$1 AND device_id=$2 AND source='browser' AND tool='chrome' AND provider='chatgpt.com' AND staged_generation IS NULL AND head_count>0
 UNION ALL SELECT s.normalized_key,s.first_at,s.message_head_count>0 FROM public.readmodel_conversation_raw_stage s
 JOIN public.readmodel_conversation_raw b USING(organization_id,device_id,source,tool,provider,initial_key)
 JOIN public.readmodel_conversation_global_epoch e ON e.organization_id=s.organization_id AND e.generation=s.generation
 WHERE s.organization_id=$1 AND s.device_id=$2 AND s.source='browser' AND s.tool='chrome' AND s.provider='chatgpt.com'
 AND e.phase IN ('preparing','committed') AND s.generation=b.staged_generation AND s.side=$3 AND s.head_count>0)
 SELECT normalized_key,min(first_at),count(*)::bigint,count(*) FILTER(WHERE message)::bigint FROM members GROUP BY normalized_key`,
		`SELECT initial_key,first_at,raw_count,message_raw_count FROM public.readmodel_conversation_global
 WHERE organization_id=$1 AND device_id=$2 AND source='browser' AND tool='chrome' AND provider='chatgpt.com' AND staged_generation IS NULL AND raw_count>0 AND $3::smallint IS NOT NULL
 UNION ALL SELECT s.initial_key,s.first_at,s.raw_count,s.message_raw_count FROM public.readmodel_conversation_global_stage s
 JOIN public.readmodel_conversation_global b USING(organization_id,device_id,source,tool,provider,initial_key)
 JOIN public.readmodel_conversation_global_epoch e ON e.organization_id=s.organization_id AND e.generation=s.generation
 WHERE s.organization_id=$1 AND s.device_id=$2 AND s.source='browser' AND s.tool='chrome' AND s.provider='chatgpt.com'
 AND e.phase IN ('preparing','committed') AND s.generation=b.staged_generation AND s.side=$3 AND s.raw_count>0`,
	}
	values := make([]map[string]conversationCanonicalValue, 0, 2)
	for _, query := range queries {
		rows, err := tx.Query(ctx, query, p.org, p.device, side)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]conversationCanonicalValue{}
		for rows.Next() {
			var key string
			var value conversationCanonicalValue
			if err = rows.Scan(&key, &value.first, &value.raw, &value.messages); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			if _, exists := got[key]; exists {
				rows.Close()
				t.Fatal("duplicate canonical representation")
			}
			got[key] = value
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			t.Fatal(err)
		}
		values = append(values, got)
	}
	if !maps.EqualFunc(values[0], values[1], func(a, b conversationCanonicalValue) bool {
		return a.first.Equal(b.first) && a.raw == b.raw && a.messages == b.messages
	}) {
		t.Fatal("canonical state differs from full raw-member oracle", values)
	}
	return values[1]
}

func TestConversationGlobalCanonicalStateKeepsRawMemberCountsAndNavigationMinimum(t *testing.T) {
	p := newConversationGlobalCanonicalStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	at := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Microsecond)
	navigation := conversationRawInput(p, "corr:synthetic-navigation-member", "conv:synthetic-members", at, 1, 0)
	message := conversationRawInput(p, "conv:synthetic-members", "conv:synthetic-members", at.Add(time.Hour), 3, 2)
	applyConversationGlobalStates(t, p, tx, navigation, message)
	got := assertCanonicalMatchesRawMembers(t, p, tx, 0)
	if v := got["conv:synthetic-members"]; len(got) != 1 || v.raw != 2 || v.messages != 1 || !v.first.Equal(at) {
		t.Fatal("canonical minimum/counts lost navigation or counted hours", got)
	}
	var before, after string
	const stamp = `SELECT tableoid::text||'/'||ctid::text||'/'||xmin::text||'/'||xmax::text FROM public.readmodel_conversation_global WHERE organization_id=$1`
	if err := tx.QueryRow(context.Background(), stamp, p.org).Scan(&before); err != nil {
		t.Fatal(err)
	}
	applyConversationGlobalStates(t, p, tx, navigation, message)
	if err := tx.QueryRow(context.Background(), stamp, p.org).Scan(&after); err != nil || before != after {
		t.Fatal("identical canonical state rewrote or locked its tuple", err)
	}
	setConversationRawSide(navigation, "old", "", at, 0, 0)
	setConversationRawSide(navigation, "new", "", at, 0, 0)
	applyConversationGlobalStates(t, p, tx, navigation)
	got = assertCanonicalMatchesRawMembers(t, p, tx, 0)
	if v := got["conv:synthetic-members"]; v.raw != 1 || v.messages != 1 || !v.first.Equal(at.Add(time.Hour)) {
		t.Fatal("lost minimum was not recomputed from retained members", got)
	}
}

func TestConversationGlobalCanonicalStateSharesCountsAcrossOuterStatementCalls(t *testing.T) {
	p := newConversationGlobalCanonicalStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	at := time.Now().UTC().Add(-48 * time.Hour)
	left := conversationRawInput(p, "corr:synthetic-shared-left", "conv:synthetic-shared", at, 1, 1)
	right := conversationRawInput(p, "corr:synthetic-shared-right", "conv:synthetic-shared", at.Add(time.Hour), 1, 1)
	for n := 0; n < 2; n++ {
		if _, err := tx.Exec(context.Background(), `SELECT public.apply_conversation_global_states($1,$2::jsonb),public.apply_conversation_global_states($1,$3::jsonb)`, p.org, conversationRawJSON(t, left), conversationRawJSON(t, right)); err != nil {
			t.Fatal(err)
		}
		if got := assertCanonicalMatchesRawMembers(t, p, tx, 0); len(got) != 1 || got["conv:synthetic-shared"].raw != 2 {
			t.Fatal("outer statement lost or duplicated a canonical member", got)
		}
	}
}

func TestConversationGlobalCanonicalStateStagesAbsentSideDeltaAndFreezesOld(t *testing.T) {
	p := newConversationGlobalCanonicalStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-72 * time.Hour)
	alias := conversationRawInput(p, "corr:synthetic-reassigned", "conv:synthetic-old", at, 2, 1)
	left := conversationRawInput(p, "corr:synthetic-existing-left", "conv:synthetic-new", at.Add(26*time.Hour), 1, 1)
	right := conversationRawInput(p, "corr:synthetic-existing-right", "conv:synthetic-new", at.Add(27*time.Hour), 1, 1)
	applyConversationGlobalStates(t, p, tx, alias, left, right)
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',$2)`, p.org, at); err != nil {
		t.Fatal(err)
	}
	setConversationRawSide(alias, "new", "conv:synthetic-new", at.Add(25*time.Hour), 1, 1)
	applyConversationGlobalStates(t, p, tx, alias)
	old, newer := assertCanonicalMatchesRawMembers(t, p, tx, 0), assertCanonicalMatchesRawMembers(t, p, tx, 1)
	if len(old) != 2 || old["conv:synthetic-new"].raw != 2 || len(newer) != 1 || newer["conv:synthetic-new"].raw != 3 || !newer["conv:synthetic-new"].first.Equal(at.Add(25*time.Hour)) {
		t.Fatal("first staging lost an absent-side ordinary baseline", old, newer)
	}
	applyConversationGlobalStates(t, p, tx, alias, left)
	assertCanonicalMatchesRawMembers(t, p, tx, 0)
	assertCanonicalMatchesRawMembers(t, p, tx, 1)
	if _, err := tx.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='committed' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	setConversationRawSide(left, "new", "", at, 0, 0)
	applyConversationGlobalStates(t, p, tx, left)
	oldAfter := assertCanonicalMatchesRawMembers(t, p, tx, 0)
	if !maps.EqualFunc(old, oldAfter, func(a, b conversationCanonicalValue) bool {
		return a.first.Equal(b.first) && a.raw == b.raw && a.messages == b.messages
	}) {
		t.Fatal("committed publication changed the frozen old canonical view")
	}
	if got := assertCanonicalMatchesRawMembers(t, p, tx, 1); len(got) != 1 || got["conv:synthetic-new"].raw != 2 {
		t.Fatal("committed publication lost the current canonical view", got)
	}
}

func TestConversationGlobalCanonicalStateCommittedWritesDoNotRestageFoldedKeys(t *testing.T) {
	p := newConversationGlobalCanonicalStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-72 * time.Hour)
	affected := conversationRawInput(p, "corr:synthetic-folded", "conv:synthetic-retired", at, 2, 1)
	plain := conversationRawInput(p, "conv:synthetic-plain", "conv:synthetic-plain", at.Add(25*time.Hour), 1, 1)
	applyConversationGlobalStates(t, p, tx, affected, plain)
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',$2)`, p.org, at); err != nil {
		t.Fatal(err)
	}
	setConversationRawSide(affected, "new", "conv:synthetic-current", at.Add(24*time.Hour), 1, 1)
	applyConversationGlobalStates(t, p, tx, affected)
	if _, err := tx.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='committed' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	const frozen = `SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY initial_key),'[]'::jsonb)::text FROM public.readmodel_conversation_global_stage s WHERE organization_id=$1 AND side=0`
	var before, after string
	if err := tx.QueryRow(ctx, frozen, p.org).Scan(&before); err != nil {
		t.Fatal(err)
	}
	checkStages := func(wantRaw, wantCanonical int) {
		t.Helper()
		var raw, canonical int
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1),
 (SELECT count(*) FROM public.readmodel_conversation_global_stage WHERE organization_id=$1)`, p.org).Scan(&raw, &canonical); err != nil || raw != wantRaw || canonical != wantCanonical {
			t.Fatal("committed writes replenished the stage cleanup set", raw, canonical, err)
		}
		assertCanonicalMatchesRawMembers(t, p, tx, 1)
	}
	checkStages(2, 4)
	birth := conversationRawInput(p, "corr:synthetic-post-drop-birth", "conv:synthetic-current", at.Add(48*time.Hour), 1, 1)
	setConversationRawSide(birth, "old", "", at, 0, 0)
	setConversationRawSide(plain, "new", "conv:synthetic-plain", at.Add(25*time.Hour), 2, 1)
	applyConversationGlobalStates(t, p, tx, birth, plain)
	checkStages(2, 4)
	if err := tx.QueryRow(ctx, frozen, p.org).Scan(&after); err != nil || before != after {
		t.Fatal("post-drop birth changed a frozen canonical side", err)
	}
	// Simulate one atomic cleanup batch, including the stage FK anchor transition.
	if _, err := tx.Exec(ctx, `UPDATE public.readmodel_conversation_raw b SET normalized_key=s.normalized_key,first_at=s.first_at,
 head_count=s.head_count,message_head_count=s.message_head_count,staged_generation=NULL
 FROM public.readmodel_conversation_raw_stage s WHERE b.organization_id=$1 AND b.initial_key='corr:synthetic-folded'
 AND (b.organization_id,b.device_id,b.source,b.tool,b.provider,b.initial_key,b.staged_generation)=
 (s.organization_id,s.device_id,s.source,s.tool,s.provider,s.initial_key,s.generation) AND s.side=1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1 AND initial_key='corr:synthetic-folded'`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE public.readmodel_conversation_global b SET first_at=s.first_at,raw_count=s.raw_count,
 message_raw_count=s.message_raw_count,staged_generation=NULL FROM public.readmodel_conversation_global_stage s
 WHERE b.organization_id=$1 AND b.initial_key='conv:synthetic-current'
 AND (b.organization_id,b.device_id,b.source,b.tool,b.provider,b.initial_key,b.staged_generation)=
 (s.organization_id,s.device_id,s.source,s.tool,s.provider,s.initial_key,s.generation) AND s.side=1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM public.readmodel_conversation_global_stage WHERE organization_id=$1 AND initial_key='conv:synthetic-current'`, p.org); err != nil {
		t.Fatal(err)
	}
	checkStages(0, 2)
	if err := tx.QueryRow(ctx, frozen, p.org).Scan(&before); err != nil {
		t.Fatal(err)
	}
	setConversationRawSide(affected, "new", "conv:synthetic-current", at.Add(24*time.Hour), 2, 1)
	applyConversationGlobalStates(t, p, tx, affected)
	checkStages(0, 2)
	// An already-staged member may move into a wholly new, ordinary group too.
	setConversationRawSide(plain, "new", "", at, 0, 0)
	setConversationRawSide(birth, "new", "conv:synthetic-latest", at.Add(48*time.Hour), 1, 1)
	applyConversationGlobalStates(t, p, tx, plain, birth)
	checkStages(0, 2)
	if err := tx.QueryRow(ctx, frozen, p.org).Scan(&after); err != nil || before != after {
		t.Fatal("writes after folding changed the remaining frozen side", err)
	}
}

func TestConversationGlobalCanonicalStateMissingPriorGroupRollsBackRawUpdate(t *testing.T) {
	p := newConversationGlobalCanonicalStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	record := conversationRawInput(p, "corr:synthetic-missing-group", "conv:synthetic-missing-group", time.Now().UTC(), 1, 1)
	applyConversationGlobalStates(t, p, tx, record)
	if _, err := tx.Exec(ctx, `SAVEPOINT synthetic_before_corruption`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM public.readmodel_conversation_global WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SAVEPOINT synthetic_before_failed_retry`); err != nil {
		t.Fatal(err)
	}
	record["old_head_count"] = int64(2)
	record["new_head_count"] = int64(2)
	_, err := tx.Exec(ctx, `SELECT public.apply_conversation_global_states($1,$2::jsonb)`, p.org, conversationRawJSON(t, record))
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "55000" {
		t.Fatal("missing prior canonical group was silently accepted", err)
	}
	if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_before_failed_retry; RELEASE SAVEPOINT synthetic_before_failed_retry`); err != nil {
		t.Fatal(err)
	}
	var heads int64
	if err = tx.QueryRow(ctx, `SELECT head_count FROM public.readmodel_conversation_raw WHERE organization_id=$1`, p.org).Scan(&heads); err != nil || heads != 1 {
		t.Fatal("canonical failure left new raw state", heads, err)
	}
	if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_before_corruption; RELEASE SAVEPOINT synthetic_before_corruption`); err != nil {
		t.Fatal(err)
	}
	assertCanonicalMatchesRawMembers(t, p, tx, 0)
}

func TestConversationGlobalCanonicalStateLateFailureRollsBackBothComponents(t *testing.T) {
	for _, entry := range []string{"apply_conversation_global_states", "apply_conversation_global_states_core"} {
		for _, staged := range []bool{false, true} {
			t.Run(entry+"/"+map[bool]string{false: "ordinary", true: "staged"}[staged], func(t *testing.T) {
				p := newConversationGlobalCanonicalStateFixture(t)
				tx := beginConversationRawStateWork(t, p)
				ctx := context.Background()
				at := time.Now().UTC().Truncate(24 * time.Hour).Add(-48 * time.Hour)
				record := conversationRawInput(p, "corr:synthetic-canonical-fault", "conv:synthetic-canonical-old", at, 2, 1)
				table := "readmodel_conversation_global"
				if staged {
					applyConversationGlobalStates(t, p, tx, record)
					if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',$2)`, p.org, at); err != nil {
						t.Fatal(err)
					}
					setConversationRawSide(record, "new", "conv:synthetic-canonical-new", at.Add(24*time.Hour), 1, 1)
					table = "readmodel_conversation_global_stage"
				}
				if _, err := tx.Exec(ctx, `CREATE FUNCTION public.synthetic_canonical_fail() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'synthetic canonical failure'; END $f$;
 CREATE TRIGGER synthetic_canonical_fail AFTER INSERT ON public.`+table+` FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_canonical_fail(); SAVEPOINT synthetic_canonical_retry`); err != nil {
					t.Fatal(err)
				}
				_, err := tx.Exec(ctx, `SELECT public.`+entry+`($1,$2::jsonb)`, p.org, conversationRawJSON(t, record))
				var failure *pgconn.PgError
				message := "private global conversation state publication failed"
				if entry == "apply_conversation_global_states_core" {
					message = "synthetic canonical failure"
				}
				if !errors.As(err, &failure) || failure.Code != "P0001" || failure.Message != message {
					t.Fatal("late canonical failure changed its owner error boundary", err)
				}
				if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_canonical_retry; RELEASE SAVEPOINT synthetic_canonical_retry`); err != nil {
					t.Fatal(err)
				}
				var raw, canonical, rawStages, canonicalStages, flagged int
				if err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_conversation_raw WHERE organization_id=$1),
 (SELECT count(*) FROM public.readmodel_conversation_global WHERE organization_id=$1),
 (SELECT count(*) FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1),
 (SELECT count(*) FROM public.readmodel_conversation_global_stage WHERE organization_id=$1),
 (SELECT count(*) FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND staged_generation IS NOT NULL)+
 (SELECT count(*) FROM public.readmodel_conversation_global WHERE organization_id=$1 AND staged_generation IS NOT NULL)`, p.org).Scan(&raw, &canonical, &rawStages, &canonicalStages, &flagged); err != nil {
					t.Fatal(err)
				}
				want := 0
				if staged {
					want = 1
				}
				if raw != want || canonical != want || rawStages != 0 || canonicalStages != 0 || flagged != 0 {
					t.Fatal("late canonical failure left half a model", raw, canonical, rawStages, canonicalStages, flagged)
				}
				if _, err = tx.Exec(ctx, `DROP TRIGGER synthetic_canonical_fail ON public.`+table+`; DROP FUNCTION public.synthetic_canonical_fail()`); err != nil {
					t.Fatal(err)
				}
				if _, err = tx.Exec(ctx, `SELECT public.`+entry+`($1,$2::jsonb)`, p.org, conversationRawJSON(t, record)); err != nil {
					t.Fatal(err)
				}
				assertCanonicalMatchesRawMembers(t, p, tx, 0)
				if staged {
					assertCanonicalMatchesRawMembers(t, p, tx, 1)
				}
			})
		}
	}
}

func TestConversationGlobalCanonicalStateHotCoreKeepsOneWritingXidAcrossBatches(t *testing.T) {
	p := newConversationGlobalCanonicalStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Microsecond)
	chunks := make([][]map[string]any, 65)
	for n := range chunks {
		chunks[n] = []map[string]any{conversationRawInput(p, fmt.Sprintf("corr:synthetic-core-batch-%03d", n), "conv:synthetic-core-shared", at.Add(time.Duration(n)*time.Microsecond), 1, 1)}
	}
	raw, err := json.Marshal(chunks)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	tag, err := tx.Exec(ctx, `SELECT public.apply_conversation_global_states_core($1,c.value) FROM pg_catalog.jsonb_array_elements($2::jsonb) c(value)`, p.org, raw)
	if err != nil || tag.RowsAffected() != 65 {
		t.Fatal("hot core did not consume each chunk", tag.RowsAffected(), err)
	}
	var rawMembers, writingXids int
	if err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_conversation_raw WHERE organization_id=$1),
 (SELECT count(DISTINCT writer) FROM (
 SELECT xmin::text AS writer FROM public.readmodel_conversation_raw WHERE organization_id=$1
 UNION ALL SELECT xmin::text FROM public.readmodel_conversation_global WHERE organization_id=$1) written)`, p.org).Scan(&rawMembers, &writingXids); err != nil || rawMembers != 65 || writingXids != 1 {
		t.Fatal("hot chunks assigned separate writing subtransactions", rawMembers, writingXids, err)
	}
	if got := assertCanonicalMatchesRawMembers(t, p, tx, 0); len(got) != 1 || got["conv:synthetic-core-shared"].raw != 65 {
		t.Fatal("hot chunks lost shared canonical members", got)
	}
	t.Logf("global_core_chunks=65 raw_members=65 writing_xids=%d elapsed=%s", writingXids, time.Since(start))
}

func TestConversationGlobalCanonicalStateWideCorePublishes4096UniqueGroups(t *testing.T) {
	p := newConversationGlobalCanonicalStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Microsecond)
	chunks := make([][]map[string]any, 64)
	for batch := range chunks {
		for n := 0; n < 64; n++ {
			ordinal := batch*64 + n
			chunks[batch] = append(chunks[batch], conversationRawInput(p, fmt.Sprintf("corr:synthetic-wide-%08d", ordinal), fmt.Sprintf("conv:synthetic-wide-%08d", ordinal), at.Add(time.Duration(ordinal)*time.Microsecond), 1, 1))
		}
	}
	raw, err := json.Marshal(chunks)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	tag, err := tx.Exec(ctx, `SELECT public.apply_conversation_global_states_core($1,c.value) FROM pg_catalog.jsonb_array_elements($2::jsonb) c(value)`, p.org, raw)
	if err != nil || tag.RowsAffected() != 64 {
		t.Fatal("wide global core did not finish within the bounded statement", tag.RowsAffected(), err)
	}
	elapsed := time.Since(start)
	var rawMembers, groups, writingXids int
	if err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_conversation_raw WHERE organization_id=$1),
 (SELECT count(*) FROM public.readmodel_conversation_global WHERE organization_id=$1),
 (SELECT count(DISTINCT writer) FROM (
 SELECT xmin::text AS writer FROM public.readmodel_conversation_raw WHERE organization_id=$1
 UNION ALL SELECT xmin::text FROM public.readmodel_conversation_global WHERE organization_id=$1) written)`, p.org).Scan(&rawMembers, &groups, &writingXids); err != nil || rawMembers != 4096 || groups != 4096 || writingXids != 1 {
		t.Fatal("wide core produced incomplete or split-xid groups", rawMembers, groups, writingXids, err)
	}
	assertCanonicalMatchesRawMembers(t, p, tx, 0)
	t.Logf("global_wide_core chunks=64 raw_members=4096 canonical_groups=4096 writing_xids=1 elapsed=%s fixture_scope_only_not_capacity=true", elapsed)
}

func TestConversationGlobalCanonicalStateIgnoresTemporaryCatalogShadows(t *testing.T) {
	p := newConversationGlobalCanonicalStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE pg_locks(dummy integer); CREATE TEMP TABLE pg_proc(oid oid);
 CREATE TEMP TABLE pg_language(oid oid,lanname name); CREATE TEMP TABLE uuid(dummy integer);
 SET LOCAL search_path=pg_temp,public,pg_catalog`); err != nil {
		t.Fatal(err)
	}
	var previous, after string
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.current_setting('search_path')`).Scan(&previous); err != nil {
		t.Fatal(err)
	}
	if err := initializeConversationGlobalCanonicalState(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("private initialization used a temporary catalog/type", err)
	}
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.current_setting('search_path')`).Scan(&after); err != nil || after != previous {
		t.Fatal("private initialization changed caller path", previous, after, err)
	}
	var held bool
	if err := tx.QueryRow(ctx, `SELECT public.conversation_global_locks_held($1,ARRAY[$2::pg_catalog.uuid])`, p.org, p.device).Scan(&held); err != nil || !held {
		t.Fatal("temporary pg_locks hid real coordinator ownership", held, err)
	}
	record := conversationRawInput(p, "corr:synthetic-shadow-safe", "conv:synthetic-shadow-safe", time.Now().UTC(), 1, 1)
	applyConversationGlobalStates(t, p, tx, record)
	assertCanonicalMatchesRawMembers(t, p, tx, 0)
}

func TestConversationGlobalCanonicalStateRejectsPrivateDeltaForgery(t *testing.T) {
	p := newConversationGlobalCanonicalStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	delta := map[string]any{"device_id": p.device, "source": "browser", "tool": "chrome", "provider": "chatgpt.com", "canonical_key": "conv:synthetic-forged-delta", "side": 0, "raw_delta": 1, "message_delta": 1, "previous_members": 0, "previous_messages": 0}
	envelope := func(d map[string]any) map[string]any {
		return map[string]any{"phase": "idle", "generation": nil, "deltas": []map[string]any{d}}
	}
	cases := []struct {
		value any
		code  string
	}{{envelope(delta), "55000"}, {map[string]any{"phase": "idle", "deltas": []any{}}, "22023"}}
	for _, mutation := range []struct {
		field string
		value any
	}{
		{"tool", map[string]any{"image": "synthetic"}}, {"canonical_key", "data:image/png;base64,synthetic"},
		{"side", 1}, {"raw_delta", -1}, {"message_delta", 2}, {"previous_members", int64(9223372036854775807)}, {"unknown_field", true},
	} {
		record := maps.Clone(delta)
		record[mutation.field] = mutation.value
		cases = append(cases, struct {
			value any
			code  string
		}{envelope(record), "22023"})
	}
	wrongEpoch := envelope(delta)
	wrongEpoch["generation"] = 17
	cases = append(cases, struct {
		value any
		code  string
	}{wrongEpoch, "55000"})
	duplicates := envelope(delta)
	duplicates["deltas"] = []map[string]any{delta, delta}
	cases = append(cases, struct {
		value any
		code  string
	}{duplicates, "22023"})
	tooMany := make([]map[string]any, 257)
	for n := range tooMany {
		tooMany[n] = delta
	}
	overRows := envelope(delta)
	overRows["deltas"] = tooMany
	cases = append(cases, struct {
		value any
		code  string
	}{overRows, "22023"})
	overBytes := envelope(delta)
	overBytes["oversized"] = strings.Repeat("x", 8388608)
	cases = append(cases, struct {
		value any
		code  string
	}{overBytes, "22023"})
	for n, attempt := range cases {
		raw, err := json.Marshal(attempt.value)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SAVEPOINT synthetic_delta_invalid`); err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, `SELECT public.apply_conversation_global_canonical_deltas($1,$2::jsonb)`, p.org, raw)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != attempt.code || failure.Message != "private global conversation canonical state failed" {
			t.Fatal("canonical private delta accepted or disclosed invalid data", n, attempt.code, err)
		}
		if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_delta_invalid; RELEASE SAVEPOINT synthetic_delta_invalid`); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConversationGlobalCanonicalStateKeepsBothEntryPointsOwnerOnly(t *testing.T) {
	p, projector := newConversationGlobalCanonicalStatePoolFixture(t)
	ctx := context.Background()
	for _, signature := range []string{"apply_conversation_global_states", "apply_conversation_global_states_core", "apply_conversation_global_canonical_deltas", "apply_conversation_global_canonical_deltas_core", "stage_conversation_global_raw_states_core"} {
		for _, pool := range []*pgxpool.Pool{p.a.db, projector} {
			tx, err := tenantTx(ctx, pool, p.org)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, `SELECT public.`+signature+`($1,'[]'::jsonb)`, p.org)
			rollbackReadmodelWork(tx)
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != "42501" {
				t.Fatal("canonical entry point became public", signature, err)
			}
		}
	}
	tx := beginConversationRawStateWork(t, p)
	if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.apply_conversation_global_states(uuid,jsonb) TO pg_read_all_stats`); err != nil {
		t.Fatal(err)
	}
	if err := initializeConversationGlobalCanonicalState(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("canonical initializer certified unexpected execution authority")
	}
}

func TestConversationGlobalCanonicalStateMinimumPlanKeepsSixtyFourCandidatesBounded(t *testing.T) {
	p := newConversationGlobalCanonicalStateFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-48 * time.Hour)
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_raw(organization_id,device_id,source,tool,provider,initial_key,normalized_key,first_at,head_count,message_head_count)
 SELECT $1,$2,'browser','chrome','chatgpt.com','corr:synthetic-canonical-plan-'||lpad(n::text,8,'0'),
 'conv:synthetic-canonical-plan-'||lpad(n::text,8,'0'),$3::timestamptz+n*interval '1 microsecond',1,1 FROM generate_series(1,20000) n`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key,first_at,raw_count,message_raw_count)
 SELECT organization_id,device_id,source,tool,provider,normalized_key,first_at,1,1 FROM public.readmodel_conversation_raw WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	captured := make([]map[string]any, 64)
	states := make([]map[string]any, 64)
	for n := range captured {
		ordinal := 20000 - len(captured) + n + 1
		key := fmt.Sprintf("conv:synthetic-canonical-plan-%08d", ordinal)
		first := at.Add(time.Duration(ordinal) * time.Microsecond)
		captured[n] = map[string]any{"device_id": p.device, "source": "browser", "tool": "chrome", "provider": "chatgpt.com", "canonical_key": key, "side": 0,
			"raw_delta": 0, "message_delta": 0, "previous_members": 1, "previous_messages": 1,
			"baseline_raw_count": 1, "baseline_message_count": 1, "baseline_first_at": first, "base_raw_count": 1, "base_message_count": 1, "base_first_at": first, "was_staged": false, "base_exists": true}
		states[n] = conversationRawInput(p, fmt.Sprintf("corr:synthetic-canonical-plan-%08d", ordinal), key, first, 2, 1)
	}
	definition := strings.ReplaceAll(conversationGlobalCanonicalStateSQL, "\r\n", "\n")
	_, query, found := strings.Cut(definition, " WITH counts AS MATERIALIZED (\n")
	query, _, ended := strings.Cut(query, "\n IF pg_column_size(desired)>")
	if !found || !ended || strings.Count(query, " INTO desired\n") != 1 {
		t.Fatal("cannot identify exact canonical minimum query")
	}
	query = "WITH counts AS MATERIALIZED (\n" + strings.Replace(query, " INTO desired\n", "\n", 1)
	parameters := map[string]string{"captured": "$1", "tenant": "$2", "active_phase": "$3", "active_generation": "$4"}
	query = regexp.MustCompile(`[a-z_]+`).ReplaceAllStringFunc(query, func(token string) string {
		if p, ok := parameters[token]; ok {
			return p
		}
		return token
	})
	if _, err := tx.Exec(ctx, `PREPARE milvago_canonical_minimum_plan(jsonb,uuid,text,bigint) AS `+query); err != nil {
		t.Fatal(err)
	}
	input := conversationRawJSON(t, captured...)
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		if _, err := tx.Exec(ctx, `SET LOCAL plan_cache_mode=`+mode); err != nil {
			t.Fatal(err)
		}
		var explain string
		if err := tx.QueryRow(ctx, `SELECT pg_catalog.format('EXPLAIN(ANALYZE,BUFFERS,TIMING OFF,FORMAT JSON) EXECUTE milvago_canonical_minimum_plan(%L,%L,%L,NULL)',$1::jsonb,$2::pg_catalog.uuid,'idle')`, input, p.org).Scan(&explain); err != nil {
			t.Fatal(err)
		}
		var raw []byte
		if err := tx.QueryRow(ctx, explain).Scan(&raw); err != nil {
			t.Fatal("canonical minimum exceeded its bounded statement", mode, err)
		}
		var plans []struct{ Plan map[string]any }
		if len(raw) > 1048576 || json.Unmarshal(raw, &plans) != nil || len(plans) != 1 {
			t.Fatal("canonical minimum diagnostic exceeded bound")
		}
		var maximum float64
		var visit func(map[string]any)
		visit = func(node map[string]any) {
			rows, _ := node["Actual Rows"].(float64)
			filtered, _ := node["Rows Removed by Filter"].(float64)
			loops, _ := node["Actual Loops"].(float64)
			maximum = max(maximum, (rows+filtered)*loops)
			children, _ := node["Plans"].([]any)
			for _, child := range children {
				if next, ok := child.(map[string]any); ok {
					visit(next)
				}
			}
		}
		visit(plans[0].Plan)
		if maximum > 64*8 {
			t.Logf("canonical_minimum_plan_shape=%s", conversationDeltaPlanShape(raw))
			t.Fatal("canonical candidate validation walked the full retained scope", mode, maximum)
		}
		blocks, _ := plans[0].Plan["Shared Hit Blocks"].(float64)
		reads, _ := plans[0].Plan["Shared Read Blocks"].(float64)
		t.Logf("canonical_minimum_plan mode=%s raw_groups=20000 targets=64 maximum_node_work=%.0f blocks=%.0f reads=%.0f", mode, maximum, blocks+reads, reads)
	}
	var custom, generic int64
	if err := tx.QueryRow(ctx, `SELECT custom_plans,generic_plans FROM pg_catalog.pg_prepared_statements WHERE name='milvago_canonical_minimum_plan'`).Scan(&custom, &generic); err != nil || custom < 1 || generic < 1 {
		t.Fatal("canonical plan modes not actually exercised", custom, generic, err)
	}
	if _, err := tx.Exec(ctx, `DEALLOCATE milvago_canonical_minimum_plan`); err != nil {
		t.Fatal(err)
	}
	const tupleWork = `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_catalog.pg_stat_xact_user_tables
 WHERE relname LIKE 'readmodel_conversation_raw%' OR relname LIKE 'readmodel_conversation_global%'`
	var beforeWork, afterWork int64
	if err := tx.QueryRow(ctx, tupleWork).Scan(&beforeWork); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	applyConversationGlobalStates(t, p, tx, states...)
	if err := tx.QueryRow(ctx, tupleWork).Scan(&afterWork); err != nil {
		t.Fatal(err)
	}
	t.Logf("canonical_apply_changed_raw_members=64 existing_groups=20000 elapsed=%s read_tuples=%d", time.Since(start), afterWork-beforeWork)
	if afterWork-beforeWork > 64*32 {
		t.Fatal("full raw/canonical apply still walks retained scope", afterWork-beforeWork)
	}
	if err := tx.QueryRow(ctx, tupleWork).Scan(&beforeWork); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"raw", "canonical"} {
		keys := make([]string, 0, 66)
		for _, state := range states {
			field := "initial_key"
			if kind == "canonical" {
				field = "old_normalized_key"
			}
			keys = append(keys, state[field].(string))
		}
		keys = append(keys, keys[0], "corr:synthetic-nonexistent-key")
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.conversation_global_`+kind+`_rows($1,$2,'browser','chrome','chatgpt.com',$3)`, p.org, p.device, keys).Scan(&count); err != nil || count != 64 {
			t.Fatal("bounded multi-key getter lost or duplicated rows", kind, count, err)
		}
	}
	if err := tx.QueryRow(ctx, tupleWork).Scan(&afterWork); err != nil {
		t.Fatal(err)
	}
	t.Logf("global_multikey_getters targets_each=64 read_tuples=%d", afterWork-beforeWork)
	if afterWork-beforeWork > 64*16 {
		t.Fatal("multi-key global getters still walk retained scope", afterWork-beforeWork)
	}
	assertCanonicalMatchesRawMembers(t, p, tx, 0)
}
