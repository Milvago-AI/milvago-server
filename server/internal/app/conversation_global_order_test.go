package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newConversationGlobalOrderFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newConversationGlobalStorageFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationGlobalOrder(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION IF EXISTS public.conversation_global_neighbor(uuid,uuid,text,text,text,timestamptz,text,integer)`); err != nil {
			t.Error(err)
		}
	})
	return p, pool
}

func TestConversationGlobalOrderSelectsBothSidesAndFoldedNeighbors(t *testing.T) {
	p, _ := newConversationGlobalOrderFixture(t)
	ctx := context.Background()
	base := time.Now().UTC().Truncate(24 * time.Hour).Add(-72 * time.Hour)
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key,first_at,raw_count,message_raw_count)
 SELECT $1,$2,'browser','chrome','chatgpt.com',k,$3::timestamptz+n*interval '1 hour',1,m
 FROM (VALUES('conv:a',1,1),('corr:b',2,1),('conv:c',3,1),('event:d',4,1),('conv:e',5,1),('event:navigation',2,0)) v(k,n,m)`, p.org, p.device, base); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',$2);
 UPDATE public.readmodel_conversation_global SET staged_generation=17 WHERE organization_id=$1 AND initial_key IN ('corr:b','event:d');
 INSERT INTO public.readmodel_conversation_global_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,first_at,raw_count,message_raw_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,17,side,
 CASE WHEN side=0 THEN first_at WHEN initial_key='corr:b' THEN first_at+interval '3 hours' END,
 CASE WHEN side=0 OR initial_key='corr:b' THEN 1 ELSE 0 END,CASE WHEN side=0 OR initial_key='corr:b' THEN 1 ELSE 0 END
 FROM public.readmodel_conversation_global CROSS JOIN generate_series(0,1) s(side) WHERE organization_id=$1 AND staged_generation=17`, pgx.QueryExecModeSimpleProtocol, p.org, base); err != nil {
		t.Fatal(err)
	}
	check := func(point int, key string, direction int, want string) {
		t.Helper()
		rows, err := tx.Query(ctx, `SELECT initial_key FROM public.conversation_global_neighbor($1,$2,'browser','chrome','chatgpt.com',$3,$4,$5)`, p.org, p.device, base.Add(time.Duration(point)*time.Hour), key, direction)
		if err != nil {
			t.Fatal(err)
		}
		keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		if want == "" {
			if len(keys) != 0 {
				t.Fatal("neighbor invented a boundary result", keys)
			}
		} else if len(keys) != 1 || keys[0] != want {
			t.Fatal("wrong retained-view neighbor", point, key, direction, keys, want)
		}
	}
	check(1, "conv:a", 1, "corr:b")
	check(5, "conv:e", -1, "event:d")
	check(1, "conv:a", -1, "")
	check(5, "conv:e", 1, "")
	if _, err = tx.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='committed' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	check(1, "conv:a", 1, "conv:c")
	check(5, "conv:e", -1, "conv:c")
	check(5, "conv:e", 1, "corr:b")
	check(5, "corr:b", -1, "conv:e")
	check(5, "corr:b", 1, "")
	if _, err = tx.Exec(ctx, `SAVEPOINT incomplete_neighbor; DELETE FROM public.readmodel_conversation_global_stage WHERE organization_id=$1 AND initial_key='corr:b' AND side=0`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `SELECT * FROM public.conversation_global_neighbor($1,$2,'browser','chrome','chatgpt.com',$3,'conv:e',1)`, p.org, p.device, base.Add(5*time.Hour))
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "55000" {
		t.Fatal("ordered candidate bypassed complete-side validation", err)
	}
	if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT incomplete_neighbor; RELEASE SAVEPOINT incomplete_neighbor`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE public.readmodel_conversation_global SET first_at=$2,staged_generation=NULL WHERE organization_id=$1 AND initial_key='corr:b';
 DELETE FROM public.readmodel_conversation_global_stage WHERE organization_id=$1 AND initial_key='corr:b';
 DELETE FROM public.readmodel_conversation_global WHERE organization_id=$1 AND initial_key='event:d';
 UPDATE public.readmodel_conversation_global_epoch SET phase='idle',retiring_day=NULL WHERE organization_id=$1`, pgx.QueryExecModeSimpleProtocol, p.org, base.Add(5*time.Hour)); err != nil {
		t.Fatal(err)
	}
	check(1, "conv:a", 1, "conv:c")
	check(5, "conv:e", -1, "conv:c")
	check(5, "conv:e", 1, "corr:b")
}

func TestConversationGlobalOrderKeepsRolesScopeAndBoundaryValidation(t *testing.T) {
	p, pool := newConversationGlobalOrderFixture(t)
	ctx := context.Background()
	query := `SELECT * FROM public.conversation_global_neighbor($1,$2,'browser','chrome','chatgpt.com',clock_timestamp(),'conv:synthetic-order',1)`
	for _, principal := range []*pgxpool.Pool{p.a.db, pool} {
		tx, err := tenantTx(ctx, principal, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, query, p.org, p.device)
		rollbackReadmodelWork(tx)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "42501" {
			t.Fatal("restricted role obtained private neighbor access", err)
		}
	}
	for _, input := range []struct {
		org, at, key string
		direction    int
		code         string
	}{
		{"4c420000-0000-4000-8000-000000000999", "now", "conv:synthetic-order", 1, "42501"},
		{p.org, "infinity", "conv:synthetic-order", 1, "22023"},
		{p.org, "now", "invalid-key", 1, "22023"},
		{p.org, "now", "conv:synthetic-order", 0, "22023"},
	} {
		tx, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, `SELECT * FROM public.conversation_global_neighbor($1,$2,'browser','chrome','chatgpt.com',$3::text::timestamptz,$4,$5)`, input.org, p.device, input.at, input.key, input.direction)
		rollbackReadmodelWork(tx)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != input.code {
			t.Fatal("order boundary or scope was accepted", input.code, err)
		}
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.conversation_global_neighbor(uuid,uuid,text,text,text,timestamptz,text,integer) TO pg_read_all_stats`); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationGlobalOrder(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("initializer blessed an unexpected neighbor grant")
	}
}

func TestConversationGlobalOrderSeeksPastLargeStagedHistory(t *testing.T) {
	p, _ := newConversationGlobalOrderFixture(t)
	ctx := context.Background()
	base := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1095)
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key,first_at,raw_count,message_raw_count,staged_generation)
 SELECT $1,$2,'browser','chrome','chatgpt.com','conv:synthetic-order-'||lpad(n::text,6,'0'),$3::timestamptz+n*interval '1 hour',1,1,17 FROM generate_series(1,20000)n;
 INSERT INTO public.readmodel_conversation_global_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,first_at,raw_count,message_raw_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,17,side,first_at+side*interval '24 hours',1,1 FROM public.readmodel_conversation_global CROSS JOIN generate_series(0,1)s(side) WHERE organization_id=$1;
 INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',$3)`, pgx.QueryExecModeSimpleProtocol, p.org, p.device, base); err != nil {
		t.Fatal(err)
	}
	stats := `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'readmodel_conversation_global%'`
	for side := 0; side < 2; side++ {
		if side == 1 {
			if _, err = tx.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='committed' WHERE organization_id=$1`, p.org); err != nil {
				t.Fatal(err)
			}
		}
		var before, after int64
		if err = tx.QueryRow(ctx, stats).Scan(&before); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		var correct bool
		if err = tx.QueryRow(ctx, `SELECT count(*)=64 AND bool_and(n.initial_key='conv:synthetic-order-'||lpad((i+1)::text,6,'0'))
 FROM generate_series(19900,19963)x(i) CROSS JOIN LATERAL public.conversation_global_neighbor($1,$2,'browser','chrome','chatgpt.com',
 $3::timestamptz+(i+$4::integer*24)*interval '1 hour','conv:synthetic-order-'||lpad(i::text,6,'0'),1)n`, p.org, p.device, base, side).Scan(&correct); err != nil || !correct {
			t.Fatal("indexed neighbor lost requests or selected the wrong epoch side", side, correct, err)
		}
		elapsed := time.Since(start)
		if err = tx.QueryRow(ctx, stats).Scan(&after); err != nil {
			t.Fatal(err)
		}
		if after-before > 2048 {
			t.Fatal("neighbor scanned the staged historical prefix", side, after-before)
		}
		t.Logf("neighbor_logical_roots=20000 keys=64 side=%d read_tuples=%d function_elapsed=%s", side, after-before, elapsed)
	}
}
