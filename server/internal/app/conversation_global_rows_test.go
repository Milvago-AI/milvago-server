package app

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const globalRowsFixtureKey = "conv:synthetic-global-rows"

func seedConversationGlobalRows(t *testing.T, p *projectionFixture, staged bool) {
	t.Helper()
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for _, query := range []string{
		`INSERT INTO public.readmodel_conversation_raw(organization_id,device_id,source,tool,provider,initial_key,normalized_key,first_at,head_count,message_head_count)
 VALUES($1,$2,'browser','chrome','chatgpt.com',$3,$3,date_trunc('day',statement_timestamp(),'UTC')-interval '2 days',2,1)`,
		`INSERT INTO public.readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key,first_at,raw_count,message_raw_count)
 VALUES($1,$2,'browser','chrome','chatgpt.com',$3,date_trunc('day',statement_timestamp(),'UTC')-interval '2 days',2,1)`,
	} {
		if _, err = tx.Exec(ctx, query, p.org, p.device, globalRowsFixtureKey); err != nil {
			t.Fatal(err)
		}
	}
	if staged {
		for _, query := range []string{
			`UPDATE public.readmodel_conversation_raw SET staged_generation=17 WHERE organization_id=$1`,
			`UPDATE public.readmodel_conversation_global SET staged_generation=17 WHERE organization_id=$1`,
			`INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day)
 VALUES($1,17,'preparing',date_trunc('day',statement_timestamp(),'UTC')-interval '2 days')`,
			`INSERT INTO public.readmodel_conversation_raw_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,normalized_key,first_at,head_count,message_head_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,17,0,normalized_key,first_at,head_count,message_head_count FROM public.readmodel_conversation_raw WHERE organization_id=$1`,
			`INSERT INTO public.readmodel_conversation_raw_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,head_count,message_head_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,17,1,0,0 FROM public.readmodel_conversation_raw WHERE organization_id=$1`,
			`INSERT INTO public.readmodel_conversation_global_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,first_at,raw_count,message_raw_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,17,0,first_at,raw_count,message_raw_count FROM public.readmodel_conversation_global WHERE organization_id=$1`,
			`INSERT INTO public.readmodel_conversation_global_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,raw_count,message_raw_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,17,1,0,0 FROM public.readmodel_conversation_global WHERE organization_id=$1`,
		} {
			if _, err = tx.Exec(ctx, query, p.org); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func assertConversationGlobalRows(t *testing.T, p *projectionFixture, tx pgx.Tx, want int64, empty bool) {
	t.Helper()
	for _, shape := range []struct{ name, count, messages string }{
		{"raw", "head_count", "message_head_count"},
		{"canonical", "raw_count", "message_raw_count"},
	} {
		var count, messages int64
		var noTime bool
		err := tx.QueryRow(context.Background(), `SELECT `+shape.count+`,`+shape.messages+`,first_at IS NULL FROM public.conversation_global_`+shape.name+`_rows($1,$2,'browser','chrome','chatgpt.com',$3)`,
			p.org, p.device, []string{globalRowsFixtureKey, globalRowsFixtureKey, "conv:synthetic-global-absent"}).Scan(&count, &messages, &noTime)
		wantMessages := int64(1)
		if empty {
			wantMessages = 0
		}
		if err != nil || count != want || messages != wantMessages || noTime != empty {
			t.Fatal("global reader selected an incoherent side", shape.name, count, messages, noTime, err)
		}
		var rows int
		if err = tx.QueryRow(context.Background(), `SELECT count(*) FROM public.conversation_global_`+shape.name+`_rows($1,$2,'browser','chrome','chatgpt.com',$3)`,
			p.org, p.device, []string{globalRowsFixtureKey, globalRowsFixtureKey}).Scan(&rows); err != nil || rows != 1 {
			t.Fatal("duplicate keys duplicated a global state", rows, err)
		}
	}
}

func TestConversationGlobalRowsChooseCompleteOldAndNewSides(t *testing.T) {
	for _, staged := range []bool{false, true} {
		p, _ := newConversationGlobalStorageFixture(t)
		seedConversationGlobalRows(t, p, staged)
		ctx := context.Background()
		tx, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		assertConversationGlobalRows(t, p, tx, 2, false)
		if staged {
			if _, err = tx.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='committed' WHERE organization_id=$1`, p.org); err != nil {
				rollbackReadmodelWork(tx)
				t.Fatal(err)
			}
			assertConversationGlobalRows(t, p, tx, 0, true)
		}
		rollbackReadmodelWork(tx)
	}
}

func TestConversationGlobalRowsRefuseIncompleteStages(t *testing.T) {
	p, _ := newConversationGlobalStorageFixture(t)
	seedConversationGlobalRows(t, p, true)
	ctx := context.Background()
	for _, mutation := range []string{
		`DELETE FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1`,
		`UPDATE public.readmodel_conversation_global_epoch SET generation=18 WHERE organization_id=$1`,
		`UPDATE public.readmodel_conversation_global_epoch SET phase='idle',retiring_day=NULL WHERE organization_id=$1`,
		`DELETE FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1 AND side=0`,
		`DELETE FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1 AND side=1`,
		`DELETE FROM public.readmodel_conversation_global_stage WHERE organization_id=$1 AND side=0`,
		`DELETE FROM public.readmodel_conversation_global_stage WHERE organization_id=$1 AND side=1`,
	} {
		name := "raw"
		if strings.Contains(mutation, "global_stage") {
			name = "canonical"
		}
		tx, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, mutation, p.org); err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, `SELECT * FROM public.conversation_global_`+name+`_rows($1,$2,'browser','chrome','chatgpt.com',$3)`, p.org, p.device, []string{globalRowsFixtureKey})
		rollbackReadmodelWork(tx)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "55000" || strings.Contains(failure.Message, globalRowsFixtureKey) {
			t.Fatal("global reader accepted or disclosed an incomplete stage", err)
		}
	}
}

func TestConversationGlobalRowsRejectMalformedScopesAndDirectPrincipals(t *testing.T) {
	p, projector := newConversationGlobalStorageFixture(t)
	ctx := context.Background()
	for _, shape := range []string{"raw", "canonical"} {
		for _, attempt := range []struct {
			pool                       *pgxpool.Pool
			keys, source, tenant, code string
		}{
			{p.a.db, `ARRAY['conv:synthetic']`, "browser", "$1", "42501"},
			{projector, `ARRAY['conv:synthetic']`, "browser", "$1", "42501"},
			{p.admin, `ARRAY['conv:synthetic']`, "browser", "'4c420000-0000-4000-8000-000000000999'::uuid", "42501"},
			{p.admin, `ARRAY['conv:synthetic']`, "unsupported", "$1", "22023"},
			{p.admin, `ARRAY[NULL::text]`, "browser", "$1", "22023"},
			{p.admin, `ARRAY['data:image/png;base64,synthetic']`, "browser", "$1", "22023"},
			{p.admin, `array_fill('conv:synthetic'::text,ARRAY[257])`, "browser", "$1", "22023"},
			{p.admin, `array_fill('conv:synthetic'::text,ARRAY[1],ARRAY[0])`, "browser", "$1", "22023"},
			{p.admin, `array_fill('conv:synthetic'::text,ARRAY[1,1])`, "browser", "$1", "22023"},
			{p.admin, `ARRAY['conv:'||repeat('x',4096)]`, "browser", "$1", "22023"},
		} {
			tx, err := tenantTx(ctx, attempt.pool, p.org)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, `SELECT * FROM public.conversation_global_`+shape+`_rows(`+attempt.tenant+`,$2,'`+attempt.source+`','chrome','chatgpt.com',`+attempt.keys+`) WHERE $1::uuid IS NOT NULL`, p.org, p.device)
			rollbackReadmodelWork(tx)
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != attempt.code {
				t.Fatal("global reader accepted an invalid scope or caller", shape, attempt.code, err)
			}
		}
		for _, keys := range []string{`ARRAY[]::text[]`, `NULL::text[]`, `ARRAY['conv:synthetic-absent']`} {
			tx, err := tenantTx(ctx, p.admin, p.org)
			if err != nil {
				t.Fatal(err)
			}
			var count int
			err = tx.QueryRow(ctx, `SELECT count(*) FROM public.conversation_global_`+shape+`_rows($1,$2,'browser','chrome','chatgpt.com',`+keys+`)`, p.org, p.device).Scan(&count)
			rollbackReadmodelWork(tx)
			if err != nil || count != 0 {
				t.Fatal("empty or absent keys fabricated a global state", count, err)
			}
		}
	}
}

func TestConversationGlobalRowsRefuseUnexpectedExecuteGrant(t *testing.T) {
	p, _ := newConversationGlobalStorageFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.conversation_global_raw_rows(uuid,uuid,text,text,text,text[]) TO pg_read_all_stats`); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationGlobalRows(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("global reader installation certified unexpected authority")
	}
}

func TestConversationGlobalRowsMinimumKeepsPrivateScopeAndRejectsRetiredSide(t *testing.T) {
	p, projector := newConversationGlobalStorageFixture(t)
	seedConversationGlobalRows(t, p, true)
	ctx := context.Background()
	for _, principal := range []*pgxpool.Pool{p.a.db, projector} {
		tx, err := tenantTx(ctx, principal, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, `SELECT * FROM public.conversation_global_raw_minimum($1,$2,'browser','chrome','chatgpt.com',$3,false)`, p.org, p.device, globalRowsFixtureKey)
		rollbackReadmodelWork(tx)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "42501" {
			t.Fatal("private minimum became directly executable", err)
		}
	}
	for _, attempt := range []struct {
		tenant, keys, code string
		committed          bool
	}{
		{"'4c420000-0000-4000-8000-000000000999'::uuid", "$3", "42501", false},
		{"$1", "'data:image/png;base64,synthetic'", "22023", false},
		{"$1", "$3", "22023", true},
	} {
		tx, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		if attempt.committed {
			if _, err = tx.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='committed' WHERE organization_id=$1`, p.org); err != nil {
				rollbackReadmodelWork(tx)
				t.Fatal(err)
			}
		}
		_, err = tx.Exec(ctx, `SELECT * FROM public.conversation_global_raw_minimum(`+attempt.tenant+`,$2,'browser','chrome','chatgpt.com',`+attempt.keys+`,false) WHERE $1::uuid IS NOT NULL AND $3::text IS NOT NULL`, p.org, p.device, globalRowsFixtureKey)
		rollbackReadmodelWork(tx)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != attempt.code {
			t.Fatal("private minimum accepted an invalid scope or retired side", attempt.code, err)
		}
	}
}

func TestConversationGlobalRowsSeekMinimumAcrossDisjointStates(t *testing.T) {
	p, _ := newConversationGlobalStorageFixture(t)
	seedConversationGlobalRows(t, p, true)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_raw(organization_id,device_id,source,tool,provider,initial_key,normalized_key,first_at,head_count,message_head_count)
 SELECT organization_id,device_id,source,tool,provider,'corr:synthetic-global-later',normalized_key,first_at+interval '1 hour',1,0
 FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND initial_key=$2`, p.org, globalRowsFixtureKey); err != nil {
		t.Fatal(err)
	}
	assertMinimum := func(newSide bool, want string) {
		t.Helper()
		var key string
		if err := tx.QueryRow(ctx, `SELECT initial_key FROM public.conversation_global_raw_minimum($1,$2,'browser','chrome','chatgpt.com',$3,$4)`, p.org, p.device, globalRowsFixtureKey, newSide).Scan(&key); err != nil || key != want {
			t.Fatal("global minimum chose the wrong indexed representation", key, want, err)
		}
	}
	assertMinimum(false, globalRowsFixtureKey)
	assertMinimum(true, "corr:synthetic-global-later")
	if _, err = tx.Exec(ctx, `UPDATE public.readmodel_conversation_raw SET first_at=first_at-interval '1 hour' WHERE organization_id=$1 AND initial_key='corr:synthetic-global-later'`, p.org); err != nil {
		t.Fatal(err)
	}
	// Equal timestamps retain the same database key collation across both streams.
	assertMinimum(false, globalRowsFixtureKey)
	if _, err = tx.Exec(ctx, `UPDATE public.readmodel_conversation_raw SET initial_key='conv:aaa-synthetic-global' WHERE organization_id=$1 AND initial_key='corr:synthetic-global-later'`, p.org); err != nil {
		t.Fatal(err)
	}
	assertMinimum(false, "conv:aaa-synthetic-global")
	if _, err = tx.Exec(ctx, `DELETE FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND initial_key='conv:aaa-synthetic-global'`, p.org); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.conversation_global_raw_minimum($1,$2,'browser','chrome','chatgpt.com',$3,true)`, p.org, p.device, globalRowsFixtureKey).Scan(&count); err != nil || count != 0 {
		t.Fatal("zero new-side states created a fictitious minimum", count, err)
	}
	// Staged rows cannot become a candidate from a stale, unflagged base anchor.
	if _, err = tx.Exec(ctx, `UPDATE public.readmodel_conversation_raw SET staged_generation=NULL WHERE organization_id=$1 AND initial_key=$2;
`, p.org, globalRowsFixtureKey); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE public.readmodel_conversation_raw SET first_at=first_at+interval '1 day' WHERE organization_id=$1 AND initial_key=$2`, p.org, globalRowsFixtureKey); err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `SELECT * FROM public.conversation_global_raw_minimum($1,$2,'browser','chrome','chatgpt.com',$3,false)`, p.org, p.device, globalRowsFixtureKey)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "55000" {
		t.Fatal("global minimum accepted a stale stage anchor", err)
	}
}

func TestConversationGlobalRowsMinimumPlanDoesNotWalkStagedOrZeroPrefixes(t *testing.T) {
	p, _ := newConversationGlobalStorageFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_raw(organization_id,device_id,source,tool,provider,initial_key,normalized_key,first_at,head_count,message_head_count,staged_generation)
 SELECT $1,$2,'browser','chrome','chatgpt.com','corr:synthetic-minimum-'||lpad(n::text,8,'0'),$3,
 date_trunc('day',statement_timestamp(),'UTC')-interval '2 days'+n*interval '1 microsecond',1,1,CASE WHEN n<=10000 THEN 17 ELSE NULL END
 FROM generate_series(1,20000) n`, p.org, p.device, globalRowsFixtureKey); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_raw_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,normalized_key,first_at,head_count,message_head_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,17,0,normalized_key,first_at,head_count,message_head_count
 FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND staged_generation=17`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_raw_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,head_count,message_head_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,17,1,0,0
 FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND staged_generation=17`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day)
 VALUES($1,17,'preparing',date_trunc('day',statement_timestamp(),'UTC')-interval '2 days')`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = boundStorageTransaction(ctx, tx); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []struct {
		newSide bool
		key     string
	}{
		{false, "corr:synthetic-minimum-00000001"},
		{true, "corr:synthetic-minimum-00010001"},
	} {
		var key string
		if err = tx.QueryRow(ctx, `SELECT initial_key FROM public.conversation_global_raw_minimum($1,$2,'browser','chrome','chatgpt.com',$3,$4)`, p.org, p.device, globalRowsFixtureKey, expected.newSide).Scan(&key); err != nil || key != expected.key {
			t.Fatal("large global minimum returned an incorrect raw member", key, expected.key, err)
		}
	}
	indexRows, err := tx.Query(ctx, `SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
 WHERE i.inhparent IN ('public.readmodel_conversation_raw_members'::regclass,'public.readmodel_conversation_raw_stage_members'::regclass)`)
	if err != nil {
		t.Fatal(err)
	}
	indexNames, err := pgx.CollectRows(indexRows, pgx.RowTo[string])
	if err != nil || len(indexNames) != 32 {
		t.Fatal("ordered minimum index leaves missing", len(indexNames), err)
	}
	orderedIndices := map[string]bool{}
	for _, name := range indexNames {
		orderedIndices[name] = true
	}
	// Explain the exact production candidate SELECT, replacing only PL/pgSQL
	// local names with bound parameters, so a future predicate regression is seen.
	definition := strings.ReplaceAll(conversationGlobalRowsSQL, "\r\n", "\n")
	_, query, found := strings.Cut(definition, " SELECT c.initial_key,c.first_at,c.generation INTO chosen_key,chosen_at,chosen_generation FROM (")
	query, _, ended := strings.Cut(query, ") c ORDER BY c.first_at,c.initial_key LIMIT 1;")
	if !found || !ended {
		t.Fatal("cannot identify global minimum candidate query")
	}
	query = "SELECT c.initial_key,c.first_at,c.generation FROM (" + query + ") c ORDER BY c.first_at,c.initial_key LIMIT 1"
	parameters := map[string]string{"tenant": "$1", "device_key": "$2", "source_name": "$3", "tool_name": "$4", "provider_name": "$5", "normalized": "$6", "active_generation": "$7", "chosen_side": "$8", "active_phase": "$9"}
	query = regexp.MustCompile(`[a-z_]+`).ReplaceAllStringFunc(query, func(token string) string {
		if parameter, ok := parameters[token]; ok {
			return parameter
		}
		return token
	})
	if _, err = tx.Exec(ctx, `PREPARE milvago_global_minimum_plan(uuid,uuid,text,text,text,text,bigint,smallint,text) AS `+query); err != nil {
		t.Fatal("cannot prepare the production minimum candidate query", err)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		if _, err = tx.Exec(ctx, `SET LOCAL plan_cache_mode=`+mode); err != nil {
			t.Fatal(err)
		}
		for _, side := range []int16{0, 1} {
			var raw []byte
			var explain string
			if err = tx.QueryRow(ctx, `SELECT format('EXPLAIN(ANALYZE,BUFFERS,TIMING OFF,FORMAT JSON) EXECUTE milvago_global_minimum_plan(%L,%L,%L,%L,%L,%L,%L,%L,%L)',
 $1::uuid,$2::uuid,$3::text,$4::text,$5::text,$6::text,$7::bigint,$8::smallint,$9::text)`, p.org, p.device, "browser", "chrome", "chatgpt.com", globalRowsFixtureKey, int64(17), side, "preparing").Scan(&explain); err != nil {
				t.Fatal(err)
			}
			if err = tx.QueryRow(ctx, explain).Scan(&raw); err != nil {
				t.Fatal("global minimum plan exceeded the bounded statement", mode, side, err)
			}
			var plans []struct{ Plan map[string]any }
			if len(raw) > 1048576 || json.Unmarshal(raw, &plans) != nil || len(plans) != 1 {
				t.Fatal("global minimum diagnostic plan exceeded its bound")
			}
			var maximumWork float64
			var indices int
			var visit func(map[string]any)
			visit = func(node map[string]any) {
				rows, _ := node["Actual Rows"].(float64)
				filtered, _ := node["Rows Removed by Filter"].(float64)
				loops, _ := node["Actual Loops"].(float64)
				maximumWork = max(maximumWork, (rows+filtered)*loops)
				if name, _ := node["Index Name"].(string); orderedIndices[name] && loops > 0 {
					indices++
				}
				children, _ := node["Plans"].([]any)
				for _, child := range children {
					if next, ok := child.(map[string]any); ok {
						visit(next)
					}
				}
			}
			visit(plans[0].Plan)
			if maximumWork > 128 || indices < 2 {
				t.Logf("global_minimum_plan_shape=%s", conversationDeltaPlanShape(raw))
				t.Fatal("global minimum walked a whole staged or zero-state prefix", mode, side, maximumWork, indices)
			}
			t.Logf("global_minimum_plan mode=%s side=%d raw_keys=20000 maximum_node_work=%.0f ordered_indices=%d", mode, side, maximumWork, indices)
		}
	}
	var generic, custom int64
	if err = tx.QueryRow(ctx, `SELECT generic_plans,custom_plans FROM pg_prepared_statements WHERE name='milvago_global_minimum_plan'`).Scan(&generic, &custom); err != nil || generic < 2 || custom < 2 {
		t.Fatal("minimum plan test did not exercise both prepared-plan modes", generic, custom, err)
	}
	if _, err = tx.Exec(ctx, `DEALLOCATE milvago_global_minimum_plan`); err != nil {
		t.Fatal(err)
	}
}

func TestConversationGlobalRowsKeepStatementSnapshotAcrossEpochCommit(t *testing.T) {
	p, _ := newConversationGlobalStorageFixture(t)
	seedConversationGlobalRows(t, p, true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	writer, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(writer)
	const gate int64 = 726403247
	if _, err = writer.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, gate); err != nil {
		t.Fatal(err)
	}
	readerConn, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer readerConn.Close(context.Background())
	reader, err := readerConn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(reader)
	if _, err = reader.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	// A separate monitor avoids borrowing a third connection from a small pool.
	monitor, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer monitor.Close(context.Background())
	type result struct {
		count int64
		err   error
	}
	done := make(chan result, 1)
	readerPID := reader.Conn().PgConn().PID()
	go func() {
		var count int64
		err := reader.QueryRow(ctx, `WITH gate AS MATERIALIZED(SELECT $1::uuid tenant,pg_advisory_xact_lock_shared($3::bigint))
 SELECT r.raw_count FROM gate g CROSS JOIN LATERAL public.conversation_global_canonical_rows(g.tenant,$2,'browser','chrome','chatgpt.com',ARRAY['conv:synthetic-global-rows']) r`, p.org, p.device, gate).Scan(&count)
		done <- result{count, err}
	}()
	// Release and join before rollback can reuse the reader connection on failure.
	joined := false
	defer func() {
		if !joined {
			cancel()
			rollbackReadmodelWork(writer)
			<-done
		}
	}()
	waiting := false
	for !waiting {
		if err = monitor.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND NOT granted)`, readerPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if !waiting {
			select {
			case early := <-done:
				joined = true
				t.Fatal("snapshot reader escaped the gate", early.err)
			case <-ctx.Done():
				t.Fatal("snapshot reader did not reach its gate")
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	if _, err = writer.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='committed' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	old := <-done
	joined = true
	if old.err != nil || old.count != 2 {
		t.Fatal("a statement mixed pre-retirement data and a new epoch", old.count, old.err)
	}
	assertConversationGlobalRows(t, p, reader, 0, true)
}
