package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestReadmodelHealthObservationDeltasSourcePublicationAcknowledgesOnlyAppliedCounters(t *testing.T) {
	p := newHealthObservationDeltasFixture(t)
	ctx := context.Background()
	cfg := p.admin.Config().Copy()
	cfg.ConnConfig.User, cfg.ConnConfig.Password = "milvago_projector", "fixture-projector"
	cfg.MaxConns, cfg.MinConns = 2, 0
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	at := time.Now().UTC().Add(-time.Minute)
	const id = "00000000-0000-0000-0000-000000000000"
	seedHealthProviderReport(t, p, id, at, `[{"provider":"synthetic-coupled","navigations":5,"prompts_network":2,"prompts_dom":3,"responses_dom":4}]`)
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, pool, p.org, 32, 32); err != nil || pass.Reports != 1 || pass.Completed != 1 {
		t.Fatal("source ACK preceded provider classification and counters", pass, err)
	}
	assertCounts := func(want [6]int64) {
		t.Helper()
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		assertHealthGlobalTotals(t, tx, p.org, want)
	}
	assertCounts([6]int64{1, 1, 1, 0, 5, 0})
	if _, err = p.admin.Exec(ctx, `UPDATE public.detector_health SET payload=jsonb_set(payload,'{providers}','[{"provider":"synthetic-coupled","navigations":2}]'::jsonb)
 WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, id); err != nil {
		t.Fatal(err)
	}
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionBatch(ctx, pool, p.org, 1); err != nil || pass.Reports != 1 || !pass.Complete {
		t.Fatal("single report wrapper did not apply replacement delta", pass, err)
	}
	assertCounts([6]int64{1, 1, 1, 0, 2, 0})
	if _, err = p.admin.Exec(ctx, `ALTER TABLE milvago_storage.health_provider_observations_h00 DISABLE TRIGGER health_observations_delete`); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.detector_health WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, id); err != nil {
		t.Fatal(err)
	}
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, pool, p.org, 32, 32); err == nil || !pass.Deferred {
		t.Fatal("partial observation producer acknowledged deleted source", pass, err)
	}
	assertCounts([6]int64{1, 1, 1, 0, 2, 0})
	var pending int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.health_projection_work WHERE organization_id=$1`, p.org).Scan(&pending); err != nil || pending != 1 {
		t.Fatal("failed delta lost report custody", pending, err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE milvago_storage.health_provider_observations_h00 ENABLE TRIGGER health_observations_delete`); err != nil {
		t.Fatal(err)
	}
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, pool, p.org, 32, 32); err != nil || pass.Reports != 1 || pass.Completed != 1 {
		t.Fatal("source deletion did not recover", pass, err)
	}
	assertCounts([6]int64{})
}

func TestReadmodelHealthObservationDeltasExpiryAndRetirementRemoveBoundedContributions(t *testing.T) {
	for _, operation := range []string{"expiry", "retirement"} {
		t.Run(operation, func(t *testing.T) {
			p := newHealthObservationDeltasFixture(t)
			ctx := context.Background()
			tx := beginHealthTotalsOwnerWork(t, p)
			at := time.Now().UTC().Add(-time.Minute)
			deadline := at
			if operation == "retirement" {
				deadline = at.Add(24 * time.Hour)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO public.health_provider_observations
 (organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses,generation,stream,transition_at)
 SELECT $1,$2,md5('health-maintenance-'||n)::uuid,$3,'synthetic-maintenance',7,$3,$4,$4,1,2,3,4,1,1,$4
 FROM generate_series(1,501)n`, p.org, p.device, at, deadline); err != nil {
				rollbackReadmodelWork(tx)
				t.Fatal(err)
			}
			assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 1, 501, 0, 501, 0})
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			day := at.Truncate(24 * time.Hour)
			for n, want := range []int64{500, 1, 0} {
				var removed int64
				var err error
				if operation == "expiry" {
					removed, err = purgeHealthProviderObservationsBatch(ctx, p.admin, p.org, 5000)
				} else {
					tx, err := tenantTx(ctx, p.admin, p.org)
					if err != nil {
						t.Fatal(err)
					}
					if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
						rollbackReadmodelWork(tx)
						t.Fatal(err)
					}
					var ready bool
					ready, removed, err = retireHealthProjectionRange(ctx, tx, p.org, day, day.AddDate(0, 0, 1))
					if err == nil && ready != (n == 2) {
						rollbackReadmodelWork(tx)
						t.Fatal("retirement readiness preceded aggregate cleanup", n, ready)
					}
					if err == nil {
						err = tx.Commit(ctx)
					}
					rollbackReadmodelWork(tx)
				}
				if err != nil || removed != want {
					t.Fatal("active maintenance lost its device/key bound", operation, n, removed, want, err)
				}
			}
			tx, err := p.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			assertHealthGlobalTotals(t, tx, p.org, [6]int64{})
			var exact bool
			if err = tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.health_provider_device_totals WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.health_provider_observations WHERE organization_id=$1)
 AND (SELECT sum((details->>'health_provider_observations')::bigint)=501 FROM public.audit
 WHERE organization_id=$1 AND details ? 'health_provider_observations')`, p.org).Scan(&exact); err != nil || !exact {
				t.Fatal("maintenance did not atomically remove and audit contributions", exact, err)
			}
		})
	}
}

func newHealthObservationDeltasFixture(t *testing.T) *projectionFixture {
	t.Helper()
	p := newHealthClassifyFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for range 2 {
		if err = initializeReadmodelHealthObservationDeltas(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := p.admin.Exec(ctx, `DO $cleanup$ DECLARE r regclass; BEGIN
 FOR r IN SELECT 'public.health_provider_observations'::regclass UNION ALL SELECT inhrelid FROM pg_inherits WHERE inhparent='public.health_provider_observations'::regclass LOOP
 EXECUTE format('DROP TRIGGER health_observations_insert ON %s',r);
 EXECUTE format('DROP TRIGGER health_observations_update ON %s',r);
 EXECUTE format('DROP TRIGGER health_observations_delete ON %s',r);
 END LOOP; END $cleanup$;
 DROP FUNCTION public.project_health_provider_observations(),public.require_health_provider_observation_writers()`)
		if err != nil {
			t.Error(err)
		}
	})
	return p
}

func TestReadmodelHealthObservationDeltasClassificationAndNativeDeviceCascade(t *testing.T) {
	p := newHealthObservationDeltasFixture(t)
	ctx := context.Background()
	// Isolate model cascades from unrelated source facts that restrict deletion.
	if err := p.admin.QueryRow(ctx, `INSERT INTO public.devices(organization_id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,'','test','0.5.0','approved') RETURNING id`, p.org, hash(randomToken())).Scan(&p.device); err != nil {
		t.Fatal(err)
	}

	tx := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `INSERT INTO public.health_provider_observations
 (organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses)
 SELECT $1,$2,md5('health-hook-'||n)::uuid,now()-interval '1 hour','synthetic-hook',7,
 now()-CASE n WHEN 3 THEN interval '3 days' ELSE interval '30 minutes' END,
 now()+interval '3 days',now()+interval '3 days',n,2*n,3*n,4*n FROM generate_series(1,3)n`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	var keys []byte
	if err := tx.QueryRow(ctx, `SELECT jsonb_agg(jsonb_build_object('device',device_id,'id',report_id,'at',received_at))
 FROM public.health_provider_observations WHERE organization_id=$1`, p.org).Scan(&keys); err != nil {
		t.Fatal(err)
	}
	var changed int64
	if err := tx.QueryRow(ctx, `SELECT public.classify_health_provider_reports($1,$2::jsonb)`, p.org, keys).Scan(&changed); err != nil || changed != 3 {
		t.Fatal(changed, err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 1, 2, 1, 3, 15})
	if err := tx.QueryRow(ctx, `SELECT public.classify_health_provider_reports($1,$2::jsonb)`, p.org, keys).Scan(&changed); err != nil || changed != 0 {
		t.Fatal(changed, err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 1, 2, 1, 3, 15})
	if _, err := tx.Exec(ctx, `UPDATE public.health_provider_observations SET navigations=0 WHERE organization_id=$1 AND stream=1`, p.org); err != nil {
		t.Fatal(err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 0, 2, 1, 0, 15})
	if _, err := tx.Exec(ctx, `UPDATE public.health_provider_observations SET stream=2 WHERE organization_id=$1 AND stream=1`, p.org); err != nil {
		t.Fatal(err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 0, 0, 3, 0, 30})
	if _, err := tx.Exec(ctx, `DELETE FROM public.devices WHERE organization_id=$1 AND id=$2`, p.org, p.device); err != nil {
		t.Fatal("observation and totals native cascades counted twice", err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{})
	var exact bool
	if err := tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.health_provider_observations WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.health_provider_device_totals WHERE organization_id=$1)`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal(exact, err)
	}
}

func TestReadmodelHealthObservationDeltasRejectDisabledLeafAndRollbackClassification(t *testing.T) {
	p := newHealthObservationDeltasFixture(t)
	ctx := context.Background()
	tx := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `INSERT INTO public.health_provider_observations
 (organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses)
 VALUES($1,$2,'00000000-0000-0000-0000-000000000000',now()-interval '1 hour','synthetic-hook',7,
 now()-interval '30 minutes',now()+interval '1 day',now()+interval '1 day',1,2,3,4)`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE milvago_storage.health_provider_observations_h00 DISABLE TRIGGER health_observations_delete;
 SAVEPOINT missing_observation_producer`); err != nil {
		t.Fatal(err)
	}
	var changed int64
	if err := tx.QueryRow(ctx, `SELECT public.classify_health_provider_reports($1,jsonb_build_array(jsonb_build_object(
 'device',$2::uuid,'id','00000000-0000-0000-0000-000000000000','at',now()-interval '1 hour')))`, p.org, p.device).Scan(&changed); err == nil {
		t.Fatal("classification ignored disabled leaf producer")
	}
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT missing_observation_producer`); err != nil {
		t.Fatal(err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{})
	var exact bool
	if err := tx.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(generation=0 AND stream=0) FROM public.health_provider_observations WHERE organization_id=$1`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal(exact, err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE milvago_storage.health_provider_observations_h00 ENABLE TRIGGER health_observations_delete`); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `SELECT public.classify_health_provider_reports($1,jsonb_build_array(jsonb_build_object(
 'device',$2::uuid,'id','00000000-0000-0000-0000-000000000000','at',now()-interval '1 hour')))`, p.org, p.device).Scan(&changed); err != nil || changed != 1 {
		t.Fatal(changed, err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 1, 1, 0, 1, 0})
	if _, err := tx.Exec(ctx, `DELETE FROM public.health_provider_observations WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{})
}

func TestReadmodelHealthObservationDeltasExpiryPinsDeviceBeforeDerivedRows(t *testing.T) {
	p := newHealthObservationDeltasFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seed := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(seed)
	if _, err := seed.Exec(ctx, `INSERT INTO public.health_provider_observations(organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses,generation,stream,transition_at)
 VALUES($1,$2,'00000000-0000-0000-0000-000000000000',now()-interval '1 hour','synthetic-parent-lock',7,
 now()-interval '1 hour',now()+interval '1 day',now()-interval '1 second',1,2,3,4,1,1,now()-interval '1 second')`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if err := seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var workerPID int
	if err := p.admin.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&workerPID); err != nil {
		t.Fatal(err)
	}
	holder, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(context.Background())
	if _, err = holder.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, p.org); err != nil {
		t.Fatal(err)
	}
	tx, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT 1 FROM public.devices WHERE organization_id=$1 AND id=$2 FOR UPDATE`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		removed int64
		err     error
	}
	done := make(chan outcome, 1)
	go func() {
		removed, err := purgeHealthProviderObservationsBatch(ctx, p.admin, p.org, 1)
		done <- outcome{removed, err}
	}()
	blocked := false
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if err = tx.QueryRow(ctx, `SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))`, workerPID).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !blocked {
		t.Fatal("expiry worker did not reach the held native device lock")
	}
	var pinned int
	if err = tx.QueryRow(ctx, `SELECT 1 FROM public.health_provider_observations WHERE organization_id=$1 AND device_id=$2 FOR UPDATE NOWAIT`, p.org, p.device).Scan(&pinned); err != nil || pinned != 1 {
		t.Fatal("expiry deleted provider rows before pinning its counter device", pinned, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-done:
		if result.err != nil || result.removed != 1 {
			t.Fatal("expiry did not resume after native parent release", result.removed, result.err)
		}
	case <-ctx.Done():
		t.Fatal("expiry did not finish after native parent release", ctx.Err())
	}
}
