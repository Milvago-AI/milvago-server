package app

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestDeviceRateBatchLocksCountersInDeviceOrder(t *testing.T) {
	for _, valid := range []bool{true, false} {
		name := "valid-device-pinned"
		if !valid {
			name = "invalid-credential-does-not-pin"
		}
		t.Run(name, func(t *testing.T) { testDeviceRateBatchCounterLocks(t, valid) })
	}
}

func testDeviceRateBatchCounterLocks(t *testing.T, valid bool) {
	f := newOutageFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	devices := []string{"dd000000-0000-4000-8000-000000000001", "dd000000-0000-4000-8000-000000000002"}
	digests := [][]byte{bytes.Repeat([]byte{0xab}, 32), bytes.Repeat([]byte{0xac}, 32)}
	secondDigest := digests[1]
	secondResult := int16(1)
	if !valid {
		secondDigest = bytes.Repeat([]byte{0xad}, 32)
		secondResult = -1
	}
	if _, err := f.f.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1,d.id,d.credential,'Synthetic admission order','test','test','approved' FROM unnest($2::uuid[],$3::bytea[]) d(id,credential)`, f.f.org, devices, digests); err != nil {
		t.Fatal(err)
	}
	var results []int16
	if err := f.f.a.db.QueryRow(ctx, `SELECT public.consume_device_rate_batch($1,$2,$3,$4)`, f.f.org, devices, digests, []string{"/v2/heartbeat", "/v2/heartbeat"}).Scan(&results); err != nil {
		t.Fatal(err)
	}
	locker, err := f.f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Rollback(context.Background())
	var present int
	if err = locker.QueryRow(ctx, `SELECT 1 FROM public.device_rate_counters WHERE organization_id=$1 AND device_id=$2 AND route='/v2/heartbeat' FOR UPDATE`, f.f.org, devices[0]).Scan(&present); err != nil {
		t.Fatal(err)
	}
	actor, err := f.f.a.db.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer actor.Release()
	// The fixture intentionally owns a one-connection migration pool. Observe
	// and probe through a separate connection while its first counter is locked.
	observer, err := pgx.ConnectConfig(ctx, f.f.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close(context.Background())
	done := make(chan error, 1)
	go func() {
		var values []int16
		err := actor.QueryRow(ctx, `SELECT public.consume_device_rate_batch($1,$2,$3,$4)`, f.f.org,
			slices.Repeat([]string{devices[1], devices[0]}, 4), slices.Repeat([][]byte{secondDigest, digests[0]}, 4),
			slices.Repeat([]string{"/v2/heartbeat"}, 8)).Scan(&values)
		if err == nil && !slices.Equal(values, slices.Repeat([]int16{secondResult, 1}, 4)) {
			err = errors.New("ordered group lost an admission")
		}
		done <- err
	}()
	finished := false
	defer func() {
		if !finished {
			cancel()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("ordered admission actor did not stop")
			}
		}
	}()
	for {
		var waiting bool
		if err = observer.QueryRow(ctx, `SELECT cardinality(pg_blocking_pids($1::integer))>0`, actor.Conn().PgConn().PID()).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			finished = true
			t.Fatal("group did not wait for its first sorted counter", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	probe, err := observer.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Rollback(context.Background())
	if _, err = probe.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, f.f.org); err != nil {
		t.Fatal(err)
	}
	if err = probe.QueryRow(ctx, `SELECT 1 FROM public.device_rate_counters WHERE organization_id=$1 AND device_id=$2 AND route='/v2/heartbeat' FOR UPDATE NOWAIT`, f.f.org, devices[1]).Scan(&present); err != nil {
		t.Fatal("reverse input locked the later device before the sorted first device", err)
	}
	if err = probe.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	deviceProbe, err := observer.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer deviceProbe.Rollback(context.Background())
	if _, err = deviceProbe.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, f.f.org); err != nil {
		t.Fatal(err)
	}
	err = deviceProbe.QueryRow(ctx, `SELECT 1 FROM public.devices WHERE organization_id=$1 AND id=$2 FOR UPDATE NOWAIT`, f.f.org, devices[1]).Scan(&present)
	var lockError *pgconn.PgError
	if (valid && (!errors.As(err, &lockError) || lockError.Code != "55P03")) || (!valid && err != nil) {
		t.Fatal("device pins did not precede counter writes or trusted an invalid credential", valid, err)
	}
	if err = deviceProbe.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err = locker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal("ordered group did not recover after the counter was released", err)
	}
	finished = true
}

func TestDeviceRateBatchExactAcrossReplicasAndRestart(t *testing.T) {
	f := newOutageFixture(t)
	ctx := context.Background()
	for range 3 {
		window := currentRateWindow(t, f.f.admin)
		if _, err := f.f.admin.Exec(ctx, `DELETE FROM public.device_rate_counters WHERE organization_id=$1`, f.f.org); err != nil {
			t.Fatal(err)
		}
		var workers sync.WaitGroup
		outcomes := make(chan int, 80)
		for range 4 {
			batcher := newDeviceRateDatabaseBatcher(f.f.a.db)
			workers.Go(func() {
				defer batcher.close()
				var requests sync.WaitGroup
				for range 20 {
					requests.Go(func() {
						result, err := batcher.submit(ctx, f.f.org, f.device, hash(f.credential), "/v2/heartbeat")
						if err != nil {
							outcomes <- 503
						} else {
							outcomes <- int(result)
						}
					})
				}
				requests.Wait()
			})
		}
		workers.Wait()
		close(outcomes)
		counts := map[int]int{}
		for result := range outcomes {
			counts[result]++
		}
		if !currentRateWindow(t, f.f.admin).Equal(window) {
			continue
		}
		if counts[1] != 20 || counts[0] != 60 || len(counts) != 2 {
			t.Fatal("grouped admissions changed exact cross-replica quota", counts)
		}
		restarted := newDeviceRateDatabaseBatcher(f.f.a.db)
		result, err := restarted.submit(ctx, f.f.org, f.device, hash(f.credential), "/v2/heartbeat")
		restarted.close()
		if err != nil || result != 0 {
			t.Fatal("group worker restart refunded committed quota", result, err)
		}
		return
	}
	t.Fatal("grouped quota test crossed every database minute")
}

func TestDeviceRateBatchSQLBoundsAtomicityAndCallerScope(t *testing.T) {
	f := newOutageFixture(t)
	ctx := context.Background()
	connection, err := f.f.a.db.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	const other = "de000000-0000-4000-8000-000000000099"
	if _, err = connection.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, other); err != nil {
		t.Fatal(err)
	}
	defer connection.Exec(ctx, `RESET milvago.organization_id`)
	checkScope := func() {
		t.Helper()
		var scope string
		if err := connection.QueryRow(ctx, `SELECT current_setting('milvago.organization_id')`).Scan(&scope); err != nil || scope != other {
			t.Fatal("batch changed caller organization", scope, err)
		}
	}
	digest := hash(f.credential)
	badDigest := hash(randomToken())
	var results []int16
	if err = connection.QueryRow(ctx, `SELECT public.consume_device_rate_batch($1,$2,$3,$4)`, f.f.org,
		slices.Repeat([]string{f.device}, 8), [][]byte{digest, badDigest, digest, badDigest, badDigest, badDigest, badDigest, badDigest},
		[]string{"/v2/heartbeat", "/v2/events", "/v2/heartbeat", "bad-route", "/v2/events", "/v2/heartbeat", "/v2/events", "/v2/heartbeat"}).Scan(&results); err != nil ||
		!slices.Equal(results, []int16{1, -1, 1, -1, -1, -1, -1, -1}) {
		t.Fatal("batch reordered results or trusted a revoked credential", results, err)
	}
	checkScope()
	if err = connection.QueryRow(ctx, `SELECT public.consume_device_rate_batch($1,ARRAY[$2::uuid],ARRAY[$3::bytea],ARRAY['/v2/heartbeat'])`, other, f.device, digest).Scan(&results); err != nil || !slices.Equal(results, []int16{-1}) {
		t.Fatal("batch crossed organization boundary", results, err)
	}
	for _, descriptor := range []string{
		`ARRAY[$2::uuid],ARRAY[]::bytea[],ARRAY['/v2/heartbeat']`,
		`ARRAY[[$2::uuid]],ARRAY[[$3::bytea]],ARRAY[['/v2/heartbeat']]`,
		`'[0:0]={de000000-0000-4000-8000-000000000099}'::uuid[],ARRAY[$3::bytea],ARRAY['/v2/heartbeat']`,
		`ARRAY[$2::uuid,NULL::uuid],ARRAY[$3::bytea,$3::bytea],ARRAY['/v2/heartbeat','/v2/heartbeat']`,
		`array_fill($2::uuid,ARRAY[65]),array_fill($3::bytea,ARRAY[65]),array_fill('/v2/heartbeat'::text,ARRAY[65])`,
		`ARRAY[$2::uuid],ARRAY[decode('ab','hex')],ARRAY['/v2/heartbeat']`,
		`ARRAY[$2::uuid],ARRAY[$3::bytea],ARRAY[repeat('x',1048576)]`,
		// The valid first ordinal must roll back when the later route fails.
		`ARRAY[$2::uuid,$2::uuid],ARRAY[$3::bytea,$3::bytea],ARRAY['/v2/heartbeat','zzz-invalid-route']`,
		`array_fill($2::uuid,ARRAY[8]),array_fill($3::bytea,ARRAY[8]),array_fill('/v2/heartbeat'::text,ARRAY[7])||ARRAY['zzz-invalid-route']`,
	} {
		err = connection.QueryRow(ctx, `WITH bound AS (SELECT $1::uuid,$2::uuid,$3::bytea) SELECT public.consume_device_rate_batch($1,`+descriptor+`)`, f.f.org, f.device, digest).Scan(&results)
		var databaseError *pgconn.PgError
		if !errors.As(err, &databaseError) || databaseError.Code != "22023" {
			t.Fatal("malformed batch was not rejected atomically", descriptor, err)
		}
		checkScope()
	}
	var hits int
	if err = f.f.admin.QueryRow(ctx, `SELECT hits FROM public.device_rate_counters WHERE organization_id=$1 AND device_id=$2 AND route='/v2/heartbeat'`, f.f.org, f.device).Scan(&hits); err != nil || hits != 2 {
		t.Fatal("failed batch retained partial charges", hits, err)
	}
	if err = connection.QueryRow(ctx, `SELECT public.consume_device_rate_batch($1,'{}'::uuid[],'{}'::bytea[],'{}'::text[])`, f.f.org).Scan(&results); err != nil || len(results) != 0 {
		t.Fatal("empty group invented an admission", results, err)
	}
	for _, offset := range []int{-1, 1} {
		if _, err = f.f.admin.Exec(ctx, `UPDATE public.device_rate_counters SET window_start=date_trunc('minute',clock_timestamp())+$3::integer*interval '1 minute',hits=20 WHERE organization_id=$1 AND device_id=$2`, f.f.org, f.device, offset); err != nil {
			t.Fatal(err)
		}
		want := int16(1)
		if offset > 0 {
			want = 0
		}
		if err = connection.QueryRow(ctx, `SELECT public.consume_device_rate_batch($1,array_fill($2::uuid,ARRAY[8]),
 array_fill($3::bytea,ARRAY[8]),array_fill('/v2/heartbeat'::text,ARRAY[8]))`, f.f.org, f.device, digest).Scan(&results); err != nil ||
			!slices.Equal(results, slices.Repeat([]int16{want}, 8)) {
			t.Fatal("grouped rollover changed a future or spent window", results, want, err)
		}
		checkScope()
	}
	checkedCap := false
	for range 3 {
		window := currentRateWindow(t, f.f.admin)
		if _, err = f.f.admin.Exec(ctx, `UPDATE public.device_rate_counters
 SET window_start=$3,hits=(SELECT budget-2 FROM public.device_rate_routes WHERE route='/v2/heartbeat')
 WHERE organization_id=$1 AND device_id=$2 AND route='/v2/heartbeat'`, f.f.org, f.device, window); err != nil {
			t.Fatal(err)
		}
		err = connection.QueryRow(ctx, `SELECT public.consume_device_rate_batch($1,$2,$3,$4)`, f.f.org,
			slices.Repeat([]string{f.device}, 8), [][]byte{badDigest, digest, badDigest, digest, digest, digest, digest, digest},
			slices.Repeat([]string{"/v2/heartbeat"}, 8)).Scan(&results)
		if err != nil {
			t.Fatal(err)
		}
		if !currentRateWindow(t, f.f.admin).Equal(window) {
			continue
		}
		if !slices.Equal(results, []int16{-1, 1, -1, 1, 0, 0, 0, 0}) {
			t.Fatal("partially exhausted quota charged the wrong ordinals", results)
		}
		checkedCap = true
		break
	}
	if !checkedCap {
		t.Fatal("quota window changed on every mixed batch")
	}
	var exposed bool
	if err = f.f.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_proc p,aclexplode(p.proacl) a WHERE p.oid='public.consume_device_rate_batch(uuid,uuid[],bytea[],text[])'::regprocedure AND a.grantee=0)
 OR has_function_privilege('milvago_projector','public.consume_device_rate_batch(uuid,uuid[],bytea[],text[])','EXECUTE')`).Scan(&exposed); err != nil || exposed {
		t.Fatal("group admission escaped API-only execution", exposed, err)
	}
}

func TestDeviceRateBatcherSameGroupCancellationAndBoundedShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	requestContext, cancelRequest := context.WithCancel(context.Background())
	defer cancelRequest()
	first := deviceRateRequest{ctx: requestContext, organization: "first", result: make(chan deviceRateResult, 1)}
	second := deviceRateRequest{ctx: context.Background(), organization: "first", result: make(chan deviceRateResult, 1)}
	b := &deviceRateBatcher{queue: make(chan deviceRateRequest, 2), cancel: cancel}
	defer b.close()
	b.consume = func(work context.Context, _ string, requests []deviceRateRequest) ([]int16, error) {
		if len(requests) != 2 {
			return nil, errors.New("requests did not enter one transaction")
		}
		cancelRequest()
		if work.Err() != nil {
			return nil, errors.New("one caller canceled the shared transaction")
		}
		return []int16{1, 1}, nil
	}
	b.queue <- first
	b.queue <- second
	b.done.Go(func() { b.run(ctx) })
	select {
	case result := <-second.result:
		if result.err != nil || result.value != 1 {
			t.Fatal("one caller canceled another admission in the same group", result)
		}
	case <-time.After(time.Second):
		t.Fatal("same-group cancellation blocked the worker")
	}
	b.close()
	// No workers: filling the bounded queue lets us check overload and then
	// cancellation without racing an artificial SQL transaction's completion.
	blocked, stop := context.WithCancel(context.Background())
	defer stop()
	b = &deviceRateBatcher{queue: make(chan deviceRateRequest, 1), cancel: func() {}}
	b.queue <- first
	if _, err := b.submit(blocked, "de000000-0000-4000-8000-000000000001", "de000000-0000-4000-8000-000000000002", make([]byte, 32), "/v2/heartbeat"); err == nil {
		t.Fatal("full admission queue accepted unbounded work")
	}
	b.close()
}

func TestDeviceRateBatcherCancellationAndResultValidation(t *testing.T) {
	const org = "de000000-0000-4000-8000-000000000001"
	const device = "de000000-0000-4000-8000-000000000002"
	for _, values := range [][]int16{{}, {2}, {-2}} {
		batcher := newDeviceRateBatcher(func(context.Context, string, []deviceRateRequest) ([]int16, error) { return values, nil })
		if _, err := batcher.submit(context.Background(), org, device, make([]byte, 32), "/v2/heartbeat"); err == nil {
			t.Error("invalid consumer response admitted a request", values)
		}
		batcher.close()
	}
	var calls atomic.Int64
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	batcher := newDeviceRateBatcher(func(ctx context.Context, tenant string, requests []deviceRateRequest) ([]int16, error) {
		calls.Add(1)
		for _, request := range requests {
			if request.organization != tenant {
				return nil, errors.New("mixed tenant group")
			}
		}
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		results := make([]int16, len(requests))
		for i := range results {
			results[i] = 1
		}
		return results, nil
	})
	defer batcher.close()
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := batcher.submit(ctx, org, device, make([]byte, 32), "/v2/heartbeat"); first <- err }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("group worker did not start")
	}
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatal("canceled caller remained blocked", err)
	}
	second := make(chan error, 1)
	go func() {
		value, err := batcher.submit(context.Background(), org, device, make([]byte, 32), "/v2/heartbeat")
		if err == nil && value != 1 {
			err = errors.New("missing committed result")
		}
		second <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("one caller canceled an unrelated group worker")
	}
	close(release)
	if err := <-second; err != nil || calls.Load() != 2 {
		t.Fatal("caller cancellation propagated into another admission", err, calls.Load())
	}
	batcher.close()
	if _, err := batcher.submit(context.Background(), org, device, make([]byte, 32), "/v2/heartbeat"); !errors.Is(err, errDeviceRateClosed) {
		t.Fatal("shutdown accepted work without a worker", err)
	}
}

func TestDeviceRateBatchMetricsRemainAggregateAndCountFailures(t *testing.T) {
	var reject atomic.Bool
	b := newDeviceRateBatcher(func(_ context.Context, _ string, requests []deviceRateRequest) ([]int16, error) {
		if reject.Load() {
			return nil, errors.New("synthetic unavailable commit")
		}
		return []int16{1}, nil
	})
	defer b.close()
	a := &App{deviceRates: b, metrics: newAppMetrics()}
	a.registerDeviceRateMetrics()
	const org = "de000000-0000-4000-8000-000000000001"
	const device = "de000000-0000-4000-8000-000000000002"
	if _, err := b.submit(context.Background(), org, device, make([]byte, 32), "/v2/heartbeat"); err != nil {
		t.Fatal(err)
	}
	reject.Store(true)
	if _, err := b.submit(context.Background(), org, device, make([]byte, 32), "/v2/heartbeat"); err == nil {
		t.Fatal("failed commit was reported as confirmed")
	}
	metrics, err := a.metrics.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]float64{
		"milvago_device_admission_pending": 0, "milvago_device_admission_active": 0,
		"milvago_device_admission_batches_total": 2, "milvago_device_admission_requests_total": 2,
		"milvago_device_admission_failed_batches_total": 1, "milvago_device_admission_overload_total": 0,
	}
	for _, metric := range metrics {
		expected, exists := want[metric.GetName()]
		if !exists {
			continue
		}
		if len(metric.Metric) != 1 || len(metric.Metric[0].Label) != 0 {
			t.Fatal("admission metrics acquired request or tenant labels", metric.GetName())
		}
		value := metric.Metric[0].GetGauge().GetValue() + metric.Metric[0].GetCounter().GetValue()
		if value != expected {
			t.Fatal("admission telemetry miscounted confirmations", metric.GetName(), value, expected)
		}
		delete(want, metric.GetName())
	}
	if len(want) != 0 {
		t.Fatal("admission telemetry is missing", want)
	}
}

func TestDeviceRateBatchShutdownResolvesQueuedAndActiveRequests(t *testing.T) {
	const org = "de000000-0000-4000-8000-000000000001"
	const device = "de000000-0000-4000-8000-000000000002"
	const workers = 3
	started := make(chan struct{}, workers)
	b := newDeviceRateBatcherWithWorkers(workers, func(ctx context.Context, _ string, _ []deviceRateRequest) ([]int16, error) {
		started <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	defer b.close()
	outcomes := make(chan error, workers+20)
	submit := func() {
		_, err := b.submit(context.Background(), org, device, make([]byte, 32), "/v2/heartbeat")
		outcomes <- err
	}
	for range workers {
		go submit()
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("shutdown fixture did not occupy a worker")
		}
	}
	for range 20 {
		go submit()
	}
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	for len(b.queue) != 20 {
		select {
		case <-deadline.C:
			t.Fatal("shutdown fixture did not retain its queued requests")
		case <-time.After(time.Millisecond):
		}
	}
	b.close()
	for range workers + 20 {
		select {
		case err := <-outcomes:
			if err == nil {
				t.Fatal("shutdown admitted an unconfirmed request")
			}
		case <-time.After(time.Second):
			t.Fatal("shutdown abandoned an accepted request")
		}
	}
	if b.active.Load() != 0 || len(b.queue) != 0 {
		t.Fatal("shutdown retained an active group or queued descriptors")
	}
}
