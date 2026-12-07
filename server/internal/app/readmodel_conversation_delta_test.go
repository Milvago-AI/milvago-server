package app

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"
)

type conversationDeltaValue struct{ Value, Stamp string }

func conversationDeltaPlanShape(raw []byte) string {
	var plans []struct{ Plan map[string]any }
	if len(raw) > 1048576 || json.Unmarshal(raw, &plans) != nil || len(plans) != 1 {
		return "unavailable"
	}
	nodes := []map[string]any{}
	var visit func(map[string]any)
	visit = func(node map[string]any) {
		if len(nodes) >= 512 {
			return
		}
		value := map[string]any{}
		for _, key := range []string{"Node Type", "Join Type", "CTE Name", "Subplan Name", "Relation Name", "Plan Rows"} {
			if field, ok := node[key]; ok {
				value[key] = field
			}
		}
		nodes = append(nodes, value)
		children, _ := node["Plans"].([]any)
		for _, child := range children {
			if next, ok := child.(map[string]any); ok {
				visit(next)
			}
		}
	}
	visit(plans[0].Plan)
	value, err := json.Marshal(nodes)
	if err != nil || len(value) > 131072 {
		return "unavailable"
	}
	return string(value)
}

func conversationDeltaRows(t *testing.T, p *projectionFixture, at time.Time) map[string]conversationDeltaValue {
	t.Helper()
	rows, err := p.admin.Query(context.Background(), `SELECT 'correlation:'||correlation_id,conversation_id,
 tableoid::text||'/'||ctid::text||'/'||xmin::text||'/'||xmax::text
 FROM readmodel_conversation_correlations WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3 AND provider='chatgpt.com'
 UNION ALL SELECT 'head:'||initial_key,first_at::text||'/'||has_messages::text,
 tableoid::text||'/'||ctid::text||'/'||xmin::text||'/'||xmax::text
 FROM readmodel_conversation_starts WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3 AND provider='chatgpt.com'`, p.org, p.device, at)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	values := map[string]conversationDeltaValue{}
	for rows.Next() {
		var key string
		var value conversationDeltaValue
		if err = rows.Scan(&key, &value.Value, &value.Stamp); err != nil {
			t.Fatal(err)
		}
		if _, exists := values[key]; exists {
			t.Fatal("duplicate published key", key)
		}
		values[key] = value
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	return values
}

func TestReadmodelConversationDeltaPlanDoesNotRescanWholeValueSetsPerKey(t *testing.T) {
	p, pool := newConversationDirectoryFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-48 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	const keys = 4096
	if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector,correlation_id,conversation_id)
 SELECT $1,$2,('d7810000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$3::timestamptz+(n%3000)*interval '1 second',
 'prompt','chatgpt.com','browser','chrome','observed',1,1,'unknown','conversation','synthetic-plan-link-'||n,'synthetic-plan-thread-'||n
 FROM generate_series(1,$4::integer) n`, p.org, p.device, at, keys); err != nil {
		t.Fatal(err)
	}
	drainFixtureConversationDirectory(t, p, pool)
	definition := strings.ReplaceAll(readmodelConversationPublishSQL, "\r\n", "\n")
	_, remaining, found := strings.Cut(definition, "EXECUTE $source$\n")
	query, _, ended := strings.Cut(remaining, "\n $source$ USING")
	if !found || !ended {
		t.Fatal("cannot identify bounded publication plan")
	}
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SET LOCAL jit=off`); err != nil {
		t.Fatal(err)
	}
	writes := func() int64 {
		t.Helper()
		var count int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(n_tup_ins+n_tup_upd+n_tup_del),0)::bigint FROM pg_stat_xact_user_tables
 WHERE relname LIKE 'readmodel_conversation_correlations%' OR relname LIKE 'readmodel_conversation_starts%'`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	day := at.UTC().Truncate(24 * time.Hour)
	runPlan := func(phase string) {
		t.Helper()
		var raw, estimate []byte
		if err = tx.QueryRow(ctx, `EXPLAIN(FORMAT JSON) `+query, p.org, []string{p.device}, []time.Time{at}, day, day.Add(24*time.Hour), at, at.Add(time.Hour)).Scan(&estimate); err != nil || len(estimate) > 1048576 {
			t.Fatal("cannot capture bounded differential publication estimate", phase, err)
		}
		if err = tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,TIMING OFF,FORMAT JSON) `+query, p.org, []string{p.device}, []time.Time{at}, day, day.Add(24*time.Hour), at, at.Add(time.Hour)).Scan(&raw); err != nil {
			t.Logf("synthetic_conversation_delta_estimate=%s", conversationDeltaPlanShape(estimate))
			t.Fatal("differential publication plan did not complete within its bounded statement", phase, err)
		}
		if len(raw) > 1048576 {
			t.Fatal("publication plan exceeded diagnostic output bound")
		}
		var plans []struct{ Plan map[string]any }
		if err = json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
			t.Fatal("invalid publication plan", err)
		}
		var maximumRepeatedWork float64
		var inspect func(map[string]any)
		inspect = func(node map[string]any) {
			kind, _ := node["Node Type"].(string)
			name, _ := node["CTE Name"].(string)
			if kind == "Materialize" || name == "correlation_values" || name == "start_values" || name == "old_correlations" || name == "old_starts" || name == "correlation_changes" || name == "start_changes" {
				rows, _ := node["Actual Rows"].(float64)
				filtered, _ := node["Rows Removed by Filter"].(float64)
				loops, _ := node["Actual Loops"].(float64)
				maximumRepeatedWork = max(maximumRepeatedWork, (rows+filtered)*loops)
			}
			children, _ := node["Plans"].([]any)
			for _, child := range children {
				if next, ok := child.(map[string]any); ok {
					inspect(next)
				}
			}
		}
		inspect(plans[0].Plan)
		if maximumRepeatedWork > keys*128 {
			t.Logf("synthetic_conversation_delta_estimate=%s", conversationDeltaPlanShape(raw))
			t.Fatal("publication repeatedly walked whole value sets", phase, maximumRepeatedWork)
		}
		t.Logf("conversation_delta_plan phase=%s keys=%d maximum_repeated_value_rows=%.0f", phase, keys, maximumRepeatedWork)
	}
	before := writes()
	runPlan("unchanged")
	if after := writes(); after != before {
		t.Fatal("unchanged large bucket generated derived row writes", before, after)
	}
	if tag, changeErr := tx.Exec(ctx, `UPDATE shadow_events SET conversation_id='synthetic-renamed-'||conversation_id
 WHERE organization_id=$1 AND device_id=$2 AND occurred_at>=$3 AND occurred_at<$4`, p.org, p.device, at, at.Add(time.Hour)); changeErr != nil || tag.RowsAffected() != keys {
		t.Fatal("cannot change every synthetic conversation", tag, changeErr)
	}
	runPlan("replaced")
	var published int
	if err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM readmodel_conversation_starts WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3
 AND initial_key LIKE 'conv:synthetic-renamed-%')+(SELECT count(*) FROM readmodel_conversation_correlations
 WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3 AND conversation_id LIKE 'synthetic-renamed-%')`, p.org, p.device, at).Scan(&published); err != nil || published != 2*keys {
		t.Fatal("large replacement lost exact heads", published, err)
	}
	if _, err = tx.Exec(ctx, `DELETE FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND occurred_at>=$3 AND occurred_at<$4`, p.org, p.device, at, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	runPlan("removed")
	if err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM readmodel_conversation_starts WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3)+
 (SELECT count(*) FROM readmodel_conversation_correlations WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3)`, p.org, p.device, at).Scan(&published); err != nil || published != 0 {
		t.Fatal("large deletion retained stale summaries", published, err)
	}
}

func TestReadmodelConversationDeltaExpiredBucketNeedsNoSourceWalk(t *testing.T) {
	p, _ := newConversationDirectoryFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096).Add(8 * time.Hour)
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `INSERT INTO readmodel_conversation_correlations(organization_id,device_id,bucket_start,source,tool,provider,correlation_id,conversation_id)
 VALUES($1,$2,$3,'browser','chrome','chatgpt.com','synthetic-expired','expired-thread')`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO readmodel_conversation_starts(organization_id,device_id,bucket_start,source,tool,provider,initial_key,first_at,has_messages)
 VALUES($1,$2,$3,'browser','chrome','chatgpt.com','conv:expired-thread',$3,true)`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	var before, after int64
	const scans = `SELECT coalesce(sum(seq_scan+idx_scan),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'shadow_events%'`
	if err = tx.QueryRow(ctx, scans).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT public.rebuild_conversation_correlations($1,$2,$3)`, p.org, []string{p.device}, []time.Time{at}); err != nil {
		t.Fatal(err)
	}
	if err = tx.QueryRow(ctx, scans).Scan(&after); err != nil || after != before {
		t.Fatal("expired summary cleanup still walked source facts", before, after, err)
	}
	var remaining int
	if err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM readmodel_conversation_correlations WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3)+
 (SELECT count(*) FROM readmodel_conversation_starts WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3)`, p.org, p.device, at).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatal("expired summary cleanup retained old keys", remaining, err)
	}
}

func TestReadmodelConversationDeltaPreservesUnchangedTuplesAndRemovesStaleKeys(t *testing.T) {
	p, pool := newConversationDirectoryFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-24 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	id := func(number int) string { return fmt.Sprintf("d7800000-0000-4000-8000-%012d", number) }
	seed := func(number int, correlation, conversation string) {
		t.Helper()
		if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector,correlation_id,conversation_id)
 VALUES($1,$2,$3,$4,'prompt','chatgpt.com','browser','chrome','observed',1,1,'unknown','conversation',$5,$6)`, p.org, p.device, id(number), at.Add(time.Duration(number)*time.Minute), correlation, conversation); err != nil {
			t.Fatal(err)
		}
	}
	publish := func() { t.Helper(); drainFixtureConversationDirectory(t, p, pool) }
	seed(1, "synthetic-shared", "thread-z")
	seed(2, "synthetic-independent", "thread-k")
	publish()
	before := conversationDeltaRows(t, p, at)
	if len(before) != 4 || before["correlation:synthetic-shared"].Value != "thread-z" {
		t.Fatal("initial directory lost source keys", before)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,dirty_models)
 VALUES($1,$2,true,'shadow',$3,2) ON CONFLICT ON CONSTRAINT readmodel_work_pkey
 DO UPDATE SET dirty_models=readmodel_work.dirty_models|2`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	publish()
	if after := conversationDeltaRows(t, p, at); !maps.Equal(before, after) {
		t.Fatal("unchanged publication rewrote or locked existing tuples", before, after)
	}
	seed(3, "synthetic-shared", "thread-a")
	publish()
	after := conversationDeltaRows(t, p, at)
	if len(after) != 5 || after["correlation:synthetic-shared"].Value != "thread-a" || after["correlation:synthetic-shared"].Stamp == before["correlation:synthetic-shared"].Stamp {
		t.Fatal("changed source minimum was not published", after)
	}
	for _, key := range []string{"correlation:synthetic-independent", "head:conv:thread-k", "head:conv:thread-z"} {
		if before[key] != after[key] {
			t.Fatal("adding a source key rewrote an unchanged summary", key, before[key], after[key])
		}
	}
	shared := after["correlation:synthetic-shared"]
	if _, err := p.admin.Exec(ctx, `DELETE FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, id(1)); err != nil {
		t.Fatal(err)
	}
	publish()
	after = conversationDeltaRows(t, p, at)
	if _, exists := after["head:conv:thread-z"]; exists || len(after) != 4 || after["correlation:synthetic-shared"] != shared {
		t.Fatal("source deletion retained a stale head or rewrote an unchanged minimum", after)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=ANY($3::uuid[])`, p.org, p.device, []string{id(2), id(3)}); err != nil {
		t.Fatal(err)
	}
	publish()
	if after = conversationDeltaRows(t, p, at); len(after) != 0 {
		t.Fatal("empty source bucket retained published keys", after)
	}
}

func TestReadmodelConversationDeltaKeepsNavigationMinimumAndMessageEligibility(t *testing.T) {
	p, pool := newConversationDirectoryFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-72 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seed := func(id, kind string, offset time.Duration) {
		t.Helper()
		if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector,correlation_id,conversation_id)
 VALUES($1,$2,$3,$4,$5,'chatgpt.com','browser','chrome','observed',1,1,'unknown','conversation','synthetic-navigation-link','synthetic-navigation-thread')`, p.org, p.device, id, at.Add(offset), kind); err != nil {
			t.Fatal(err)
		}
	}
	check := func(wantTime time.Time, wantMessages bool) {
		t.Helper()
		drainFixtureConversationDirectory(t, p, pool)
		var first time.Time
		var messages bool
		if err := p.admin.QueryRow(ctx, `SELECT first_at,has_messages FROM readmodel_conversation_starts
 WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3 AND source='browser' AND tool='chrome'
 AND provider='chatgpt.com' AND initial_key='conv:synthetic-navigation-thread'`, p.org, p.device, at).Scan(&first, &messages); err != nil || !first.Equal(wantTime) || messages != wantMessages {
			t.Fatal("published chronology minimum or eligibility differs from source", first, messages, wantTime, wantMessages, err)
		}
	}
	const navigation = "d7820000-0000-4000-8000-000000000001"
	const prompt = "d7820000-0000-4000-8000-000000000002"
	seed(navigation, "navigation", time.Minute)
	check(at.Add(time.Minute), false)
	before := conversationDeltaRows(t, p, at)["correlation:synthetic-navigation-link"]
	seed(prompt, "prompt", 2*time.Minute)
	check(at.Add(time.Minute), true)
	if after := conversationDeltaRows(t, p, at)["correlation:synthetic-navigation-link"]; after != before {
		t.Fatal("message eligibility update rewrote unchanged correlation", before, after)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, navigation); err != nil {
		t.Fatal(err)
	}
	seed("d7820000-0000-4000-8000-000000000003", "navigation", 3*time.Minute)
	check(at.Add(2*time.Minute), true)
	if _, err := p.admin.Exec(ctx, `DELETE FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, prompt); err != nil {
		t.Fatal(err)
	}
	check(at.Add(3*time.Minute), false)
	if after := conversationDeltaRows(t, p, at)["correlation:synthetic-navigation-link"]; after != before {
		t.Fatal("message deletion rewrote unchanged correlation", before, after)
	}
}

func TestReadmodelConversationDeltaLateFailureRollsBackDeletedAndChangedKeys(t *testing.T) {
	p, pool := newConversationDirectoryFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-96 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seed := func(id, conversation string) {
		t.Helper()
		if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector,correlation_id,conversation_id)
 VALUES($1,$2,$3,$4,'prompt','chatgpt.com','browser','chrome','observed',1,1,'unknown','conversation','synthetic-rollback-link',$5)`, p.org, p.device, id, at.Add(time.Minute), conversation); err != nil {
			t.Fatal(err)
		}
	}
	const original = "d7830000-0000-4000-8000-000000000001"
	seed(original, "thread-z")
	drainFixtureConversationDirectory(t, p, pool)
	before := conversationDeltaRows(t, p, at)
	if _, err := p.admin.Exec(ctx, `DELETE FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, original); err != nil {
		t.Fatal(err)
	}
	seed("d7830000-0000-4000-8000-000000000002", "thread-a")
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_fail_delta_commit() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN RAISE EXCEPTION 'synthetic late delta failure'; END $f$;
 CREATE TRIGGER synthetic_fail_delta_commit AFTER INSERT ON public.readmodel_conversation_starts
 FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_fail_delta_commit()`); err != nil {
		t.Fatal(err)
	}
	pass, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildShadowBuckets)
	if err == nil || pass.Published != 0 || pass.Deferred != 1 {
		t.Fatal("late differential failure acknowledged source work", pass, err)
	}
	after := conversationDeltaRows(t, p, at)
	if len(after) != len(before) {
		t.Fatal("late failure committed inserted or deleted keys", before, after)
	}
	for key, value := range before {
		if next, exists := after[key]; !exists || next.Value != value.Value {
			t.Fatal("late failure committed changed correlation or head", key, value, next)
		}
	}
	var pending int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_work WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3 AND attempts>0`, p.org, p.device, at).Scan(&pending); err != nil || pending != 1 {
		t.Fatal("late failure lost retry marker", pending, err)
	}
	if _, err = p.admin.Exec(ctx, `DROP TRIGGER synthetic_fail_delta_commit ON public.readmodel_conversation_starts;
 DROP FUNCTION public.synthetic_fail_delta_commit()`); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE readmodel_work SET available_at=clock_timestamp() WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	drainFixtureConversationDirectory(t, p, pool)
	after = conversationDeltaRows(t, p, at)
	if len(after) != 2 || after["correlation:synthetic-rollback-link"].Value != "thread-a" {
		t.Fatal("retry did not publish exact replacement", after)
	}
	if _, exists := after["head:conv:thread-z"]; exists {
		t.Fatal("retry kept deleted head", after)
	}
}
