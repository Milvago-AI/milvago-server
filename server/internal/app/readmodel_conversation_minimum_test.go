package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// This fixture measures only the private directory lookup, with synthetic
// hourly minima. It does not qualify source ingestion or retained message data.
func TestReadmodelConversationMinimumScale(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_CORRELATION_SCALE") != "1" {
		t.Skip("requires the isolated bounded conversation minimum qualification")
	}
	p, _ := newConversationDirectoryFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var anchor time.Time
	if err := p.admin.QueryRow(ctx, `SELECT date_trunc('day',statement_timestamp(),'UTC')`).Scan(&anchor); err != nil {
		t.Fatal(err)
	}
	const correlations, hours = 10, 21600
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_conversation_correlations
 (organization_id,device_id,bucket_start,source,tool,provider,correlation_id,conversation_id)
 SELECT $1,$2,$3::timestamptz-h.n*interval '1 hour','browser','chrome','synthetic-conversation.example.invalid',
 'synthetic-scale-'||k.n,CASE WHEN h.n=10800 THEN 'thread-a'
 WHEN h.n=6 AND k.n%2=0 THEN 'thread-m'
 WHEN h.n=6 THEN 'thread-n' ELSE 'thread-z' END
 FROM generate_series(0,9) k(n) CROSS JOIN generate_series(0,21599) h(n)`, p.org, p.device, anchor); err != nil {
		t.Fatal("synthetic hourly directory could not be prepared", err)
	}
	certifyFixtureConversationDirectory(t, p)
	keys := make([]string, correlations)
	for n := range keys {
		keys[n] = fmt.Sprintf("synthetic-scale-%d", n)
	}
	_, query, found := strings.Cut(readmodelConversationReadsSQL, "directory_query text:=$directory$")
	query, _, ended := strings.Cut(query, "$directory$;")
	if !found || !ended || !strings.HasPrefix(strings.TrimSpace(query), "SELECT ") {
		t.Fatal("conversation reader's actual directory statement is unavailable")
	}
	// The aggregate control describes the previous access pattern. Its minimum
	// is the independent correctness oracle for the ordered probes below.
	control := `SELECT coalesce(jsonb_object_agg(c.correlation_id,c.minimum),'{}'::jsonb) FROM (
 SELECT c.correlation_id,min(c.conversation_id) minimum FROM public.readmodel_conversation_correlations c
 WHERE c.organization_id=$1 AND c.device_id=$2 AND c.source=$3 AND c.tool=$4 AND c.provider=$5
 AND c.correlation_id=ANY($6::text[]) AND c.bucket_start>=$7 AND c.bucket_start<$8
 AND NOT(date_trunc('day',c.bucket_start,'UTC')=ANY($9::timestamptz[])) GROUP BY c.correlation_id) c`
	args := []any{p.org, p.device, "browser", "chrome", "synthetic-conversation.example.invalid", keys,
		anchor.AddDate(0, 0, -1095), anchor.AddDate(0, 0, 2), []time.Time{}}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		t.Fatal(err)
	}
	// The API has no direct authority over this private model. Run the access
	// measurements as its owner with the same scope and custom statement mode.
	owner, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	if _, err = owner.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	var configured bool
	if err = owner.QueryRow(ctx, `SELECT 'enable_sort=off'=ANY(proconfig) AND 'jit=off'=ANY(proconfig)
 FROM pg_proc WHERE oid='public.read_conversation_correlations(uuid,uuid,text,text,text,text[])'::regprocedure`).Scan(&configured); err != nil || !configured {
		t.Fatal("directory access measurement does not match its installed function settings", configured, err)
	}
	// EXPLAIN the embedded statement under the real function's scoped settings.
	// The old aggregate and missing-index controls use these settings too.
	if _, err = owner.Exec(ctx, `SET LOCAL enable_sort=off; SET LOCAL jit=off`); err != nil {
		t.Fatal(err)
	}
	var expected map[string]string
	if err = owner.QueryRow(ctx, control, append([]any{pgx.QueryExecModeExec}, args...)...).Scan(&expected); err != nil || len(expected) != correlations {
		t.Fatal("independent directory aggregate did not retain every key", len(expected), err)
	}
	var privateRows int
	if err = owner.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_conversation_correlations WHERE organization_id=$1`, p.org).Scan(&privateRows); err != nil || privateRows != correlations*hours {
		t.Fatal("directory scale fixture does not have its declared physical rows", privateRows, err)
	}
	for pass := range 2 {
		if pass == 1 {
			if _, err = owner.Exec(ctx, `ANALYZE public.readmodel_conversation_correlations`); err != nil {
				t.Fatal(err)
			}
		}
		var got map[string]string
		if err = owner.QueryRow(ctx, query, append([]any{pgx.QueryExecModeExec}, args...)...).Scan(&got); err != nil {
			t.Fatal(err)
		}
		for _, key := range keys {
			if got[key] != expected[key] || got[key] != "thread-a" {
				t.Fatal("ordered conversation minimum differs from the complete aggregate")
			}
		}
		if len(got) != len(expected) {
			t.Fatal("ordered conversation minimum returned unexpected keys")
		}
		probes := conversationMinimumPlanVisits(t, ctx, owner, query, args)
		if probes > 128 || probes < correlations {
			t.Errorf("ordered minimum scanned %.0f model rows for %d requested keys", probes, correlations)
		}
		if pass == 0 {
			old := conversationMinimumPlanVisits(t, ctx, owner, control, args)
			if old < correlations*hours {
				t.Fatal("aggregate control did not demonstrate the retained-hour scan", old)
			}
			if _, err = owner.Exec(ctx, `SAVEPOINT missing_minimum_index; DROP INDEX public.readmodel_conversation_correlations_minimum`); err != nil {
				t.Fatal(err)
			}
			missingIndex := conversationMinimumPlanVisits(t, ctx, owner, query, args)
			if _, err = owner.Exec(ctx, `ROLLBACK TO SAVEPOINT missing_minimum_index; RELEASE SAVEPOINT missing_minimum_index`); err != nil {
				t.Fatal(err)
			}
			if missingIndex < correlations*hours {
				t.Fatal("missing-index control did not demonstrate the ordered probe's dependency", missingIndex)
			}
			t.Logf("conversation_minimum_scale physical_private_rows=%d keys=%d before_analyze_probes=%.0f aggregate_control_rows=%.0f missing_index_rows=%.0f", privateRows, correlations, probes, old, missingIndex)
		} else {
			t.Logf("conversation_minimum_scale after_analyze_probes=%.0f", probes)
		}
	}
	var retainedAt, until time.Time
	var globalReader bool
	var days int
	if err = owner.QueryRow(ctx, `SELECT greatest(statement_timestamp()-s.retention_days*interval '24 hours', f.retained_after),
 statement_timestamp(), s.retention_days, to_regprocedure('public.read_conversation_global_correlations_bulk(uuid,uuid[],text[],text[],text[],text[])') IS NOT NULL
 FROM public.settings s LEFT JOIN public.conversation_read_floors f USING(organization_id) WHERE s.organization_id=$1`, p.org).Scan(&retainedAt, &until, &days, &globalReader); err != nil {
		t.Fatal(err)
	}
	if !anchor.Add(-10800*time.Hour).Before(retainedAt) || !anchor.Add(-6*time.Hour).After(retainedAt) || !anchor.Before(until) {
		t.Fatal("synthetic winners do not straddle this tenant's retention cutoff")
	}
	retainedArgs := append([]any(nil), args...)
	retainedArgs[6], retainedArgs[7] = retainedAt, until
	var retained map[string]string
	if err = owner.QueryRow(ctx, control, append([]any{pgx.QueryExecModeExec}, retainedArgs...)...).Scan(&retained); err != nil || len(retained) != correlations {
		t.Fatal("independent retained aggregate did not resolve every key", len(retained), err)
	}
	for i, key := range keys {
		want := "thread-m"
		if i%2 == 1 {
			want = "thread-n"
		}
		if expected[key] != "thread-a" || retained[key] != want {
			t.Fatal("fixture did not distinguish expired and current minima", i)
		}
	}
	t.Logf("correlation_minimum_retention days=%d keys=%d expired_winners=%d retained_winners=%d global_rpc_installed=%t", days, len(keys), len(expected), len(retained), globalReader)
	// Execute the real granted RPC too; a separate owner statement alone does
	// not establish that the runtime actually uses the ordered lookup.
	rows, err := tx.Query(ctx, `SELECT * FROM public.read_conversation_correlations($1,$2,$3,$4,$5,$6)`, args[:6]...)
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]string{}
	for rows.Next() {
		var key, value string
		if err = rows.Scan(&key, &value); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		values[key] = value
	}
	err = rows.Err()
	rows.Close()
	if err != nil || len(values) != correlations {
		t.Fatal("runtime directory RPC did not return the complete scale result", len(values), err)
	}
	for i, key := range keys {
		if values[key] != retained[key] {
			t.Fatalf("runtime minimum for synthetic key %d differs from the retained aggregate (expired=%t)", i, values[key] == expected[key])
		}
	}
	t.Logf("correlation_minimum_runtime verified_retained_keys=%d", len(values))
}

func conversationMinimumPlanVisits(t *testing.T, ctx context.Context, tx pgx.Tx, query string, args []any) float64 {
	t.Helper()
	var raw []byte
	if err := tx.QueryRow(ctx, `EXPLAIN (ANALYZE,BUFFERS,TIMING OFF,FORMAT JSON) `+query,
		append([]any{pgx.QueryExecModeExec}, args...)...).Scan(&raw); err != nil || len(raw) > 262144 {
		t.Fatal("directory lookup plan unavailable or beyond its fixed output limit", err)
	}
	type node struct {
		Kind     string  `json:"Node Type"`
		Index    string  `json:"Index Name"`
		Relation string  `json:"Relation Name"`
		Rows     float64 `json:"Actual Rows"`
		Loops    float64 `json:"Actual Loops"`
		Removed  float64 `json:"Rows Removed by Filter"`
		Plans    []json.RawMessage
	}
	var plans []struct{ Plan json.RawMessage }
	if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
		t.Fatal("invalid directory lookup plan")
	}
	var visit func(json.RawMessage) float64
	visit = func(raw json.RawMessage) float64 {
		var n node
		if err := json.Unmarshal(raw, &n); err != nil {
			t.Fatal(err)
		}
		var total float64
		if n.Loops > 0 {
			t.Logf("conversation_minimum_plan node=%s index=%s rows=%.0f loops=%.0f removed=%.0f", n.Kind, n.Index, n.Rows, n.Loops, n.Removed)
		}
		if strings.HasPrefix(n.Relation, "readmodel_conversation_correlations") {
			total += (n.Rows + n.Removed) * n.Loops
		}
		for _, child := range n.Plans {
			total += visit(child)
		}
		return total
	}
	return visit(plans[0].Plan)
}
