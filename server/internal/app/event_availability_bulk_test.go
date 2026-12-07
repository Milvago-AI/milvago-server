package app

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestEventAvailabilityBulkMatchesPointsAndPrunesHistory(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for day := 1; day <= 40; day++ {
		if err := prepareFactStorageDay(ctx, p.admin, "dlp_decisions", time.Now().UTC().AddDate(0, 0, -day)); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().UTC().AddDate(0, 0, -2)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy)
 VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 VALUES($1,gen_random_uuid(),$4,'browser',repeat('a',64),$2,$3,'observe','observed','[]',now()+interval '1 hour')`, p.org, p.device, p.event, at); err != nil {
		t.Fatal(err)
	}
	devices := []string{p.device, p.device, p.device}
	events := []string{"e483ffff-0000-4000-8000-000000000001", p.event, p.event}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		tx, err := p.a.db.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true),set_config('plan_cache_mode',$2,true)`, p.org, mode); err != nil {
			t.Fatal(err)
		}
		var indices []int32
		if err = tx.QueryRow(ctx, `SELECT coalesce(array_agg(request_index ORDER BY request_index),'{}'::integer[])
 FROM public.retained_dlp_available_bulk($1,$2::uuid[],$3::uuid[])`, p.org, devices, events).Scan(&indices); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(indices, []int32{2, 3}) {
			t.Fatal("bulk availability lost request positions or accepted an absent event", indices)
		}
		var leaves int
		if err = tx.QueryRow(ctx, `SELECT count(DISTINCT c.oid) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation
 JOIN pg_namespace n ON n.oid=c.relnamespace WHERE l.pid=pg_backend_pid() AND c.relkind='r'
 AND n.nspname='milvago_storage' AND c.relname LIKE 'dlp_decisions_d%'`).Scan(&leaves); err != nil || leaves != 1 {
			t.Fatal("bulk availability planned unrelated physical decision dates", leaves, err)
		}
		var equivalent bool
		if err = tx.QueryRow(ctx, `SELECT coalesce(bool_and(public.retained_dlp_available($1,k.device,k.event)=(k.n=ANY($4::integer[]))),false)
 FROM unnest($2::uuid[],$3::uuid[]) WITH ORDINALITY k(device,event,n)`, p.org, devices, events, indices).Scan(&equivalent); err != nil || !equivalent {
			t.Fatal("bulk availability differs from existing point-reader semantics", equivalent, err)
		}
		rollbackReadmodelWork(tx)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET expires_at=now()-interval '1 second'
 WHERE organization_id=$1 AND device_id=$2 AND event_id=$3`, p.org, p.device, p.event); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var count int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.retained_dlp_available_bulk($1,$2::uuid[],$3::uuid[])`, p.org, devices, events).Scan(&count); err != nil || count != 0 {
		t.Fatal("bulk availability exposed physically retained expired evidence", count, err)
	}
}

func TestEventAvailabilityBulkRejectsMalformedAndForeignScope(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for _, example := range []struct{ sql, code string }{
		{`SELECT * FROM public.retained_dlp_available_bulk('d4830000-0000-4000-8000-000000000001',ARRAY[$2::uuid],ARRAY[$3::uuid]) WHERE $1::uuid IS NOT NULL`, "42501"},
		{`SELECT * FROM public.retained_dlp_available_bulk($1,'{}'::uuid[],'{}'::uuid[]) WHERE $2::uuid IS NOT NULL AND $3::uuid IS NOT NULL`, "22023"},
		{`SELECT * FROM public.retained_dlp_available_bulk($1,array_fill($2::uuid,ARRAY[257]),array_fill($3::uuid,ARRAY[257]))`, "22023"},
		{`SELECT * FROM public.retained_dlp_available_bulk($1,ARRAY[$2::uuid],ARRAY[$3::uuid,$3::uuid])`, "22023"},
		{`SELECT * FROM public.retained_dlp_available_bulk($1,ARRAY[NULL::uuid],ARRAY[$3::uuid]) WHERE $2::uuid IS NOT NULL`, "22023"},
		{`SELECT * FROM public.retained_dlp_available_bulk($1,array_fill($2::uuid,ARRAY[1],ARRAY[0]),ARRAY[$3::uuid])`, "22023"},
		{`SELECT * FROM public.retained_dlp_available_bulk($1,ARRAY[ARRAY[$2::uuid]],ARRAY[ARRAY[$3::uuid]])`, "22023"},
	} {
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, example.sql, p.org, p.device, p.event)
		rollbackReadmodelWork(tx)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != example.code {
			t.Fatal("malformed or foreign bulk request was not rejected", example.code, err)
		}
	}
}

func TestEventAvailabilityBulkContractRejectsTampering(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, statement := range []string{
		`ALTER FUNCTION public.retained_dlp_available_bulk(uuid,uuid[],uuid[]) ROWS 1000`,
		`ALTER FUNCTION public.retained_dlp_available_bulk(uuid,uuid[],uuid[]) SET jit=on`,
		`ALTER FUNCTION public.retained_dlp_available_bulk(uuid,uuid[],uuid[]) SECURITY INVOKER`,
		`GRANT EXECUTE ON FUNCTION public.retained_dlp_available_bulk(uuid,uuid[],uuid[]) TO PUBLIC`,
	} {
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if _, err = tx.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
		if err = requireEventAvailabilityReads(ctx, tx); err == nil {
			t.Fatal("altered bulk function passed runtime authority admission")
		}
		rollbackReadmodelWork(tx)
	}
}
