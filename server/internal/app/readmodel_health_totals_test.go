package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func newHealthTotalsFixture(t *testing.T) *projectionFixture {
	t.Helper()
	p, _ := newHealthEpochFixture(t)
	tx, err := p.admin.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for range 2 {
		if err = initializeReadmodelHealthTotals(context.Background(), tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TABLE public.health_provider_device_totals,public.health_provider_totals;
 DROP FUNCTION public.project_health_provider_device_totals(),public.apply_health_provider_device_delta(uuid,jsonb),public.apply_health_provider_global_delta(uuid,jsonb),public.require_health_provider_epoch_lock(uuid)`); err != nil {
			t.Error(err)
		}
	})
	return p
}

func beginHealthTotalsOwnerWork(t *testing.T, p *projectionFixture) pgx.Tx {
	t.Helper()
	tx, err := beginReadmodelWork(context.Background(), p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	var generation int64
	if err = tx.QueryRow(context.Background(), `SELECT generation FROM public.prepare_health_provider_epoch($1,24)`, p.org).Scan(&generation); err != nil || generation != 1 {
		rollbackReadmodelWork(tx)
		t.Fatal("health totals fixture has no epoch lease", generation, err)
	}
	return tx
}

func assertHealthGlobalTotals(t *testing.T, tx pgx.Tx, org string, want [6]int64) {
	t.Helper()
	var got [6]int64
	if err := tx.QueryRow(context.Background(), `SELECT count(*)::bigint,coalesce(sum(devices_reporting),0)::bigint,
 coalesce(sum(current_reports),0)::bigint,coalesce(sum(previous_reports),0)::bigint,
 coalesce(sum(navigations),0)::bigint,coalesce(sum(previous_prompts),0)::bigint
 FROM public.health_provider_totals WHERE organization_id=$1`, org).Scan(&got[0], &got[1], &got[2], &got[3], &got[4], &got[5]); err != nil || got != want {
		t.Fatal("incremental global health totals differ", got, want, err)
	}
}

func TestReadmodelHealthTotalsTransitionsCountDevicesAndHandleUpsertAndNativeCascade(t *testing.T) {
	p := newHealthTotalsFixture(t)
	ctx := context.Background()
	tx := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(tx)
	var second string
	if err := tx.QueryRow(ctx, `INSERT INTO public.devices(organization_id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,'Synthetic counter device','test','test','approved') RETURNING id`, p.org, hash(randomToken())).Scan(&second); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.health_provider_device_totals
 VALUES($1,$2,1,'synthetic-total',7,1,0,5,2,3,4,0),($1,$3,1,'synthetic-total',7,1,1,0,0,0,0,7)`, p.org, p.device, second); err != nil {
		t.Fatal(err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 1, 2, 1, 5, 7})
	if _, err := tx.Exec(ctx, `UPDATE public.health_provider_device_totals SET navigations=0,network=0,dom=0,responses=0
 WHERE organization_id=$1 AND device_id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 0, 2, 1, 0, 7})
	if _, err := tx.Exec(ctx, `INSERT INTO public.health_provider_device_totals AS d
 VALUES($1,$2,1,'synthetic-total',7,1,0,3,3,3,3,0),($1,$2,1,'synthetic-second',7,1,0,2,2,2,2,0)
 ON CONFLICT(organization_id,device_id,generation,provider,revision) DO UPDATE SET navigations=excluded.navigations,
 network=excluded.network,dom=excluded.dom,responses=excluded.responses`, p.org, p.device); err != nil {
		t.Fatal("mixed native upsert transition failed", err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{2, 2, 3, 1, 5, 7})
	if _, err := tx.Exec(ctx, `DELETE FROM public.devices WHERE organization_id=$1 AND id=$2`, p.org, second); err != nil {
		t.Fatal("native device FK cascade did not adjust health totals", err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{2, 2, 2, 0, 5, 0})
	if _, err := tx.Exec(ctx, `DELETE FROM public.health_provider_device_totals WHERE organization_id=$1 AND device_id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{})
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestReadmodelHealthTotalsTransitionRelationsCannotBeShadowedByTemporaryTables(t *testing.T) {
	p := newHealthTotalsFixture(t)
	ctx := context.Background()
	tx := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE new_device_totals(LIKE public.health_provider_device_totals) ON COMMIT DROP;
 CREATE TEMP TABLE old_device_totals(LIKE public.health_provider_device_totals) ON COMMIT DROP`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO pg_temp.new_device_totals VALUES($1,$2,1,'synthetic-shadow',7,1,0,999,999,999,999,0)`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO pg_temp.old_device_totals SELECT * FROM pg_temp.new_device_totals`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.health_provider_device_totals VALUES($1,$2,1,'synthetic-real',7,1,0,3,3,3,3,0)`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 1, 1, 0, 3, 0})
	if _, err := tx.Exec(ctx, `DELETE FROM public.health_provider_device_totals WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{})
}

func TestReadmodelHealthTotalsRejectUnknownGlobalCascadeAndRollbackDeviceTotals(t *testing.T) {
	p := newHealthTotalsFixture(t)
	ctx := context.Background()
	tx := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `INSERT INTO public.health_provider_device_totals VALUES($1,$2,1,'synthetic-preserved',7,1,0,3,3,3,3,0)`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `CREATE TABLE public.synthetic_health_global_artifact(organization_id uuid,generation bigint,provider text,revision bigint,
 FOREIGN KEY(organization_id,generation,provider,revision) REFERENCES public.health_provider_totals ON DELETE CASCADE);
 INSERT INTO public.synthetic_health_global_artifact SELECT organization_id,generation,provider,revision FROM public.health_provider_totals;
 SAVEPOINT refuse_health_cascade`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM public.health_provider_device_totals WHERE organization_id=$1`, p.org); err == nil {
		t.Fatal("unknown health global cascade was permitted")
	}
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT refuse_health_cascade`); err != nil {
		t.Fatal(err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 1, 1, 0, 3, 0})
	var exact bool
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*)=1 FROM public.synthetic_health_global_artifact)
 AND (SELECT count(*)=1 FROM public.health_provider_device_totals WHERE organization_id=$1)`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("failed global cascade changed committed device contributions", exact, err)
	}
}

func applyHealthDeviceDeltaFixture(ctx context.Context, tx pgx.Tx, org, device string, current, previous, navigations, previousPrompts int64) (int64, error) {
	var changed int64
	err := tx.QueryRow(ctx, `SELECT public.apply_health_provider_device_delta($1,jsonb_build_array(jsonb_build_object(
 'device',$2::uuid,'generation',1,'provider','synthetic-delta','revision',7,'current_reports',$3::bigint,
 'previous_reports',$4::bigint,'navigations',$5::bigint,'network',$5::bigint,'dom',$5::bigint,'responses',$5::bigint,
 'previous_prompts',$6::bigint)))`, org, device, current, previous, navigations, previousPrompts).Scan(&changed)
	return changed, err
}

func TestReadmodelHealthTotalsDeviceDeltasFoldReportsAndMoveCurrentToPrevious(t *testing.T) {
	p := newHealthTotalsFixture(t)
	ctx := context.Background()
	tx := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(tx)
	var changed int64
	if err := tx.QueryRow(ctx, `SELECT public.apply_health_provider_device_delta($1,(SELECT jsonb_agg(jsonb_build_object(
 'device',$2::uuid,'generation',1,'provider','synthetic-delta','revision',7,'current_reports',1,'previous_reports',0,
 'navigations',n,'network',n,'dom',n,'responses',n,'previous_prompts',0)) FROM generate_series(2,3)n))`, p.org, p.device).Scan(&changed); err != nil || changed != 1 {
		t.Fatal("report deltas did not coalesce into one device/provider update", changed, err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 1, 2, 0, 5, 0})
	if changed, err := applyHealthDeviceDeltaFixture(ctx, tx, p.org, p.device, -1, 0, -3, 0); err != nil || changed != 1 {
		t.Fatal("negative report delta failed before its conflict update", changed, err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 1, 1, 0, 2, 0})
	if changed, err := applyHealthDeviceDeltaFixture(ctx, tx, p.org, p.device, -1, 1, -2, 4); err != nil || changed != 1 {
		t.Fatal("current-to-previous transition failed", changed, err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 0, 0, 1, 0, 4})
	if changed, err := applyHealthDeviceDeltaFixture(ctx, tx, p.org, p.device, 0, -1, 0, -4); err != nil || changed != 1 {
		t.Fatal("last provider contribution could not expire", changed, err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{})
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.health_provider_device_totals WHERE organization_id=$1`, p.org).Scan(&count); err != nil || count != 0 {
		t.Fatal("empty device counter roots were not collected", count, err)
	}
}

func TestReadmodelHealthTotalsDeviceDeltasRefusePartialLeafProducerAndUnderflow(t *testing.T) {
	p := newHealthTotalsFixture(t)
	ctx := context.Background()
	tx := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `ALTER TABLE milvago_storage.health_provider_device_totals_h00 DISABLE TRIGGER health_device_totals_delete;
 SAVEPOINT health_missing_leaf`); err != nil {
		t.Fatal(err)
	}
	if _, err := applyHealthDeviceDeltaFixture(ctx, tx, p.org, p.device, 1, 0, 3, 0); err == nil {
		t.Fatal("partial hash-leaf transition producer accepted a counter delta")
	}
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT health_missing_leaf;
 ALTER TABLE milvago_storage.health_provider_device_totals_h00 ENABLE TRIGGER health_device_totals_delete`); err != nil {
		t.Fatal(err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{})
	if _, err := applyHealthDeviceDeltaFixture(ctx, tx, p.org, p.device, 1, 0, 3, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SAVEPOINT health_counter_underflow`); err != nil {
		t.Fatal(err)
	}
	if _, err := applyHealthDeviceDeltaFixture(ctx, tx, p.org, p.device, -2, 0, -10, 0); err == nil {
		t.Fatal("health counter underflow was silently accepted")
	}
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT health_counter_underflow`); err != nil {
		t.Fatal(err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 1, 1, 0, 3, 0})
}

func TestReadmodelHealthTotalsDeviceDeltasRejectIncomingHashLeafCascade(t *testing.T) {
	p := newHealthTotalsFixture(t)
	ctx := context.Background()
	tx := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `CREATE TABLE public.synthetic_health_leaf_artifact(organization_id uuid,device_id uuid,generation bigint,provider text,revision bigint,
 FOREIGN KEY(organization_id,device_id,generation,provider,revision) REFERENCES milvago_storage.health_provider_device_totals_h00 ON DELETE CASCADE);
 SAVEPOINT health_leaf_dependency`); err != nil {
		t.Fatal(err)
	}
	if _, err := applyHealthDeviceDeltaFixture(ctx, tx, p.org, p.device, 1, 0, 3, 0); err == nil {
		t.Fatal("a direct hash-leaf dependency bypassed the provider artifact guard")
	}
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT health_leaf_dependency`); err != nil {
		t.Fatal(err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{})
}

func TestReadmodelHealthTotalsDenseDeviceDeltasAggregateAndRemoveFourThousandKeys(t *testing.T) {
	p := newHealthTotalsFixture(t)
	ctx := context.Background()
	tx := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1,md5('health-total-device-'||n)::uuid,decode(md5('health-total-credential-'||n)||md5('health-total-credential-'||n),'hex'),
 'Synthetic aggregate device','test','test','approved' FROM generate_series(1,32)n`, p.org); err != nil {
		t.Fatal(err)
	}
	var delta []byte
	if err := tx.QueryRow(ctx, `SELECT jsonb_agg(jsonb_build_object('device',md5('health-total-device-'||n)::uuid,
 'generation',1,'provider','synthetic-total-'||c,'revision',9223372036854775807,'current_reports',1,'previous_reports',0,
 'navigations',1000000,'network',1000000,'dom',1000000,'responses',1000000,'previous_prompts',0))
 FROM generate_series(1,32)n CROSS JOIN generate_series(1,128)c`).Scan(&delta); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	var changed int64
	if err := tx.QueryRow(ctx, `SELECT public.apply_health_provider_device_delta($1,$2::jsonb)`, p.org, delta).Scan(&changed); err != nil || changed != 4096 {
		t.Fatal("dense aggregate page exceeded or lost its input keys", changed, err)
	}
	publication := time.Since(started)
	var exact bool
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*)=4096 FROM public.health_provider_device_totals WHERE organization_id=$1)
 AND (SELECT count(*)=128 AND bool_and(devices_reporting=32 AND current_reports=32 AND previous_reports=0
 AND navigations=32000000 AND network=32000000 AND dom=32000000 AND responses=32000000 AND revision=9223372036854775807)
 FROM public.health_provider_totals WHERE organization_id=$1)`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("dense aggregates lost distinct devices, counters or precision", exact, err)
	}
	if err := tx.QueryRow(ctx, `SELECT jsonb_agg(d.value||jsonb_build_object('current_reports',-1,'navigations',-1000000,
 'network',-1000000,'dom',-1000000,'responses',-1000000)) FROM jsonb_array_elements($1::jsonb)d(value)`, delta).Scan(&delta); err != nil {
		t.Fatal(err)
	}
	started = time.Now()
	if err := tx.QueryRow(ctx, `SELECT public.apply_health_provider_device_delta($1,$2::jsonb)`, p.org, delta).Scan(&changed); err != nil || changed != 4096 {
		t.Fatal("dense aggregate removal exceeded or lost its input keys", changed, err)
	}
	removal := time.Since(started)
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{})
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.health_provider_device_totals WHERE organization_id=$1`, p.org).Scan(&count); err != nil || count != 0 {
		t.Fatal("dense aggregate removal retained empty device roots", count, err)
	}
	t.Logf("health_dense_totals devices=32 providers=128 device_keys=4096 global_keys=128 publication_ms=%.3f removal_ms=%.3f live_ingestion=false cold_storage=false sla_qualification=false", float64(publication)/float64(time.Millisecond), float64(removal)/float64(time.Millisecond))
}
