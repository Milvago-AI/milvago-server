package app

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestDeviceRateExactAcrossReplicasAndRestart(t *testing.T) {
	f := newOutageFixture(t)
	ctx := context.Background()
	for range 3 {
		window := currentRateWindow(t, f.f.admin)
		if _, err := f.f.admin.Exec(ctx, `DELETE FROM public.device_rate_counters WHERE organization_id=$1 AND device_id=$2`, f.f.org, f.device); err != nil {
			t.Fatal(err)
		}
		var workers sync.WaitGroup
		outcomes := make(chan int, 80)
		for range 4 {
			replica := &App{db: f.f.a.db}
			workers.Go(func() {
				for range 20 {
					outcomes <- rateStatus(replica.checkDeviceRate(ctx, f.f.org, f.device, hash(f.credential), "/v2/heartbeat"))
				}
			})
		}
		workers.Wait()
		close(outcomes)
		counts := map[int]int{}
		for status := range outcomes {
			counts[status]++
		}
		if !currentRateWindow(t, f.f.admin).Equal(window) {
			continue
		}
		if counts[200] != 20 || counts[429] != 60 || len(counts) != 2 {
			t.Fatal("replicas changed the exact device quota", counts)
		}
		if got := rateStatus((&App{db: f.f.a.db}).checkDeviceRate(ctx, f.f.org, f.device, hash(f.credential), "/v2/heartbeat")); got != 429 {
			t.Fatal("process restart refunded spent quota", got)
		}
		return
	}
	t.Fatal("device quota did not finish within a database minute")
}

func TestDeviceRateIsolationCredentialsBoundsAndRollover(t *testing.T) {
	f := newOutageFixture(t)
	ctx := context.Background()
	check := func(org, credential, route string, want int) {
		t.Helper()
		if got := rateStatus(f.f.a.checkDeviceRate(ctx, org, f.device, hash(credential), route)); got != want {
			t.Fatalf("device admission status=%d want=%d", got, want)
		}
	}
	check(f.f.org, randomToken(), "/v2/heartbeat", 401)
	check("de000000-0000-4000-8000-000000000099", f.credential, "/v2/heartbeat", 401)
	check(f.f.org, f.credential, "/not-an-installed-route", 503)
	var rows int
	if err := f.f.admin.QueryRow(ctx, `SELECT count(*) FROM public.device_rate_counters`).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("invalid callers allocated device quota storage", rows, err)
	}
	// Saturation of arbitrary anonymous keys cannot bypass an authenticated quota.
	seedFullRateWindow(t, f.f.admin, currentRateWindow(t, f.f.admin))
	check(f.f.org, f.credential, "/v2/heartbeat", 200)
	tx, err := tenantTx(ctx, f.f.a.db, f.f.org)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var hits int
	if err = f.f.admin.QueryRow(ctx, `SELECT hits FROM public.device_rate_counters WHERE device_id=$1 AND route='/v2/heartbeat'`, f.device).Scan(&hits); err != nil || hits != 1 {
		t.Fatal("business rollback changed committed quota", hits, err)
	}
	for _, offset := range []int{-1, 1} {
		if _, err = f.f.admin.Exec(ctx, `UPDATE public.device_rate_counters SET window_start=date_trunc('minute',clock_timestamp())+$2::integer*interval '1 minute',hits=20 WHERE device_id=$1`, f.device, offset); err != nil {
			t.Fatal(err)
		}
		want := 200
		if offset > 0 {
			want = 429
		}
		check(f.f.org, f.credential, "/v2/heartbeat", want)
	}
	if _, err = f.f.admin.Exec(ctx, `UPDATE devices SET status='revoked' WHERE id=$1`, f.device); err != nil {
		t.Fatal(err)
	}
	check(f.f.org, f.credential, "/v2/events", 401)
	var readable, writable, column, publicExecute bool
	if err = f.f.a.db.QueryRow(ctx, `SELECT has_table_privilege(current_user,'public.device_rate_counters','SELECT'),
 has_table_privilege(current_user,'public.device_rate_counters','INSERT,UPDATE,DELETE'),
 has_any_column_privilege(current_user,'public.device_rate_counters','SELECT,INSERT,UPDATE'),
 EXISTS(SELECT 1 FROM pg_proc p,aclexplode(p.proacl) acl WHERE p.oid='public.consume_device_rate_budget(uuid,uuid,bytea,text)'::regprocedure AND acl.grantee=0)`).Scan(&readable, &writable, &column, &publicExecute); err != nil || readable || writable || column || publicExecute {
		t.Fatal("device quota storage or execution escaped its boundary", readable, writable, column, publicExecute, err)
	}
	if _, err = f.f.admin.Exec(ctx, `DELETE FROM devices WHERE id=$1`, f.device); err != nil {
		t.Fatal(err)
	}
	if err = f.f.admin.QueryRow(ctx, `SELECT count(*) FROM public.device_rate_counters`).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("deleted device retained quota state", rows, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got := rateStatus(f.f.a.checkDeviceRate(canceled, f.f.org, f.device, hash(f.credential), "/v2/events")); got != 503 {
		t.Fatal("unavailable quota admitted or revoked its caller", got)
	}
}

func TestDeviceRateRestoresDifferentCallerScopeAndRejectsUnknownRoutes(t *testing.T) {
	f := newOutageFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := f.f.a.db.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	const other = "de000000-0000-4000-8000-000000000099"
	if _, err = conn.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, other); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		if _, err := conn.Exec(cleanup, `RESET milvago.organization_id`); err != nil {
			t.Error("could not reset the synthetic caller tenant")
		}
	}()
	checkScope := func() {
		t.Helper()
		var scope string
		if err := conn.QueryRow(ctx, `SELECT current_setting('milvago.organization_id')`).Scan(&scope); err != nil || scope != other {
			t.Fatal("device admission changed the caller tenant", scope, err)
		}
	}
	for _, call := range []struct {
		org, credential string
		want            int16
	}{
		{f.f.org, f.credential, 1},
		{other, f.credential, -1},
		{f.f.org, randomToken(), -1},
	} {
		var result int16
		if err := conn.QueryRow(ctx, `SELECT public.consume_device_rate_budget($1,$2,$3,'/v2/heartbeat')`,
			call.org, f.device, hash(call.credential)).Scan(&result); err != nil || result != call.want {
			t.Fatal("device admission mixed tenant or credential scope", result, call.want, err)
		}
		checkScope()
	}
	var result int16
	err = conn.QueryRow(ctx, `SELECT public.consume_device_rate_budget($1,$2,$3,'/not-an-installed-route')`,
		f.f.org, f.device, hash(f.credential)).Scan(&result)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "22023" {
		t.Fatal("valid credential escaped the installed route catalogue", err)
	}
	checkScope()
	var hits int
	if err := f.f.admin.QueryRow(ctx, `SELECT hits FROM device_rate_counters WHERE organization_id=$1 AND device_id=$2 AND route='/v2/heartbeat'`, f.f.org, f.device).Scan(&hits); err != nil || hits != 1 {
		t.Fatal("rejected scope or route altered committed device charges", hits, err)
	}
}

func TestDeviceRateUpgradePreservesChargesAndTenantContext(t *testing.T) {
	f := newOutageFixture(t)
	ctx := context.Background()
	for range 3 {
		window := currentRateWindow(t, f.f.admin)
		if _, err := f.f.admin.Exec(ctx, `DELETE FROM public.device_rate_counters; DELETE FROM public.rate_windows WHERE family=1`); err != nil {
			t.Fatal(err)
		}
		if err := f.f.a.sharedRate(ctx, 1, f.device+" /v2/heartbeat", 20); err != nil {
			t.Fatal(err)
		}
		tx, err := tenantTx(ctx, f.f.admin, f.f.org)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, deviceRateUpgradeSQL); err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
		var scope string
		var hits int
		if err = tx.QueryRow(ctx, `SELECT current_setting('milvago.organization_id'),hits FROM device_rate_counters WHERE device_id=$1 AND route='/v2/heartbeat'`, f.device).Scan(&scope, &hits); err != nil || scope != f.f.org || hits != 1 {
			tx.Rollback(ctx)
			t.Fatal("upgrade lost an existing charge or its caller context", scope, hits, err)
		}
		if _, err = tx.Exec(ctx, `UPDATE device_rate_counters SET hits=19 WHERE device_id=$1`, f.device); err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, deviceRateUpgradeSQL); err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err = tx.QueryRow(ctx, `SELECT hits FROM device_rate_counters WHERE device_id=$1`, f.device).Scan(&hits); err != nil || hits != 19 {
			tx.Rollback(ctx)
			t.Fatal("repeated upgrade reduced an existing counter", hits, err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if !currentRateWindow(t, f.f.admin).Equal(window) {
			continue
		}
		if err = f.f.a.checkDeviceRate(ctx, f.f.org, f.device, hash(f.credential), "/v2/heartbeat"); err != nil {
			t.Fatal(err)
		}
		if got := rateStatus(f.f.a.checkDeviceRate(ctx, f.f.org, f.device, hash(f.credential), "/v2/heartbeat")); got != 429 {
			t.Fatal("upgrade refunded the previous minute's charges", got)
		}
		// The function must restore the scope even on a cached connection.
		conn, err := f.f.a.db.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
		if _, err = conn.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, f.f.org); err != nil {
			t.Fatal(err)
		}
		var result int16
		if err = conn.QueryRow(ctx, `SELECT public.consume_device_rate_budget($1,$2,$3,'/v2/events')`, f.f.org, f.device, hash(f.credential)).Scan(&result); err != nil || result != 1 {
			t.Fatal("valid quota call failed", result, err)
		}
		if err = conn.QueryRow(ctx, `SELECT current_setting('milvago.organization_id')`).Scan(&scope); err != nil || scope != f.f.org {
			t.Fatal("device admission leaked its internal tenant setting", scope, err)
		}
		return
	}
	t.Fatal("device quota upgrade did not finish within a database minute")
}
