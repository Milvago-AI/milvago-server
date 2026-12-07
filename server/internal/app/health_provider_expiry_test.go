package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestHealthProviderExpiryNativePlanBoundsClockAndFloorDeletion(t *testing.T) {
	p := newHealthHistoryFixture(t)
	ctx := context.Background()
	tx := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `INSERT INTO public.health_provider_observations
 (organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses)
 SELECT $1,$2,md5('health-expiry-native-'||n)::uuid,statement_timestamp()-interval '1 hour','synthetic-expiry-plan',7,
 statement_timestamp()-interval '1 hour',statement_timestamp()+interval '1 day',
 CASE WHEN n<=6000 THEN statement_timestamp()-interval '1 second' ELSE statement_timestamp()+interval '1 day' END,
 1,2,3,4 FROM generate_series(1,12000)n`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	for _, floor := range []bool{false, true} {
		if floor {
			if _, err := tx.Exec(ctx, `UPDATE public.health_provider_observations SET received_at=statement_timestamp()-interval '40 days',
 until_at=expires_at WHERE organization_id=$1`, p.org); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := tx.Exec(ctx, `ANALYZE public.health_provider_observations`); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
			if _, err := tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `SAVEPOINT health_expiry_plan`); err != nil {
				t.Fatal(err)
			}
			var raw []byte
			if err := tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) `+healthProviderExpirySQL, p.org, 32, true).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var plans []struct{ Plan readPlan }
			if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
				t.Fatal(err)
			}
			var scanned float64
			var visit func(readPlan)
			visit = func(node readPlan) {
				if strings.HasPrefix(node.Relation, "health_provider_observations_h") && strings.Contains(node.Type, "Scan") && node.Loops > 0 {
					scanned += node.Rows * node.Loops
					// Empty hash leaves can use a zero-page sequential scan. A
					// populated or filtered heap still consumes rows or blocks.
					if node.Type == "Seq Scan" && (node.Rows > 0 || node.Hit+node.Read > 0) {
						t.Error("bounded expiry reopened the retained heap", floor, mode, node.Relation)
					}
				}
				for _, child := range node.Children {
					visit(child)
				}
			}
			visit(plans[0].Plan)
			if scanned > 256 {
				t.Fatal("expiry plan exceeded its bounded source and delete probes", floor, mode, scanned)
			}
			var remaining int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.health_provider_observations WHERE organization_id=$1`, p.org).Scan(&remaining); err != nil || remaining != 11968 {
				t.Fatal("plan did not execute exactly one bounded expiry page", remaining, err)
			}
			if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT health_expiry_plan; RELEASE SAVEPOINT health_expiry_plan`); err != nil {
				t.Fatal(err)
			}
			t.Logf("health_expiry_native_plan physical_rows=12000 floor=%t mode=%s maximum=32 scanned=%.0f warm_fixture=true cold_storage=false sla_qualification=false", floor, mode, scanned)
		}
	}
}

func TestHealthProviderExpiryIsBoundedAuditedAndPreservesCurrentRows(t *testing.T) {
	p, projector := newHealthProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.health_provider_observations(organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses)
 SELECT $1,$2,md5('provider-expiry-'||n)::uuid,now()-interval '1 hour','synthetic-expiry',7,now()-interval '1 hour',now()+interval '1 day',
 CASE WHEN n<=3 THEN now()-interval '1 second' ELSE now()+interval '1 day' END,1,2,3,4 FROM generate_series(1,5)n`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	for _, pool := range []*pgxpool.Pool{p.a.db, projector} {
		if removed, err := purgeHealthProviderObservationsBatch(ctx, pool, p.org, 2); err == nil || removed != 0 {
			t.Fatal("service principal purged private provider observations", removed, err)
		}
	}
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.fail_provider_expiry_audit() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN
 IF NEW.details ? 'health_provider_observations' THEN RAISE EXCEPTION 'synthetic provider audit failure'; END IF; RETURN NEW; END $f$;
 CREATE TRIGGER fail_provider_expiry_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.fail_provider_expiry_audit()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER IF EXISTS fail_provider_expiry_audit ON public.audit; DROP FUNCTION IF EXISTS public.fail_provider_expiry_audit()`); err != nil {
			t.Error(err)
		}
	})
	if removed, err := purgeHealthProviderObservationsBatch(ctx, p.admin, p.org, 2); err == nil || removed != 0 {
		t.Fatal("provider expiry committed without audit", removed, err)
	}
	var count int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.health_provider_observations WHERE organization_id=$1`, p.org).Scan(&count); err != nil || count != 5 {
		t.Fatal("audit failure lost provider observations", count, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER fail_provider_expiry_audit ON public.audit; DROP FUNCTION public.fail_provider_expiry_audit()`); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int64{2, 1, 0} {
		if removed, err := purgeHealthProviderObservationsBatch(ctx, p.admin, p.org, 2); err != nil || removed != want {
			t.Fatal("provider expiry exceeded or lost its root budget", removed, want, err)
		}
	}
	var exact bool
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*)=2 AND bool_and(until_at>statement_timestamp()) FROM public.health_provider_observations WHERE organization_id=$1)
 AND (SELECT sum((details->>'health_provider_observations')::bigint)=3 FROM public.audit WHERE organization_id=$1 AND details ? 'health_provider_observations')`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("provider expiry removed current rows or lost audited roots", exact, err)
	}
}

func TestHealthProviderExpiryUsesMonotoneFloorAfterPolicyIncrease(t *testing.T) {
	p, _ := newHealthProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.health_provider_observations(organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses)
 SELECT $1,$2,md5('provider-floor-'||n)::uuid,now()-CASE WHEN n=1 THEN interval '2 days' ELSE interval '1 hour' END,
 'synthetic-floor',7,now()-interval '1 hour',now()+interval '1 day',now()+interval '1 day',1,2,3,4 FROM generate_series(1,2)n`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	for _, days := range []int{1, 90} {
		tx, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer rollbackReadmodelWork(tx)
			if err = sharedBarrier(ctx, tx, p.org, false); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(`+barrierKeySQL+`)`, p.org); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `UPDATE public.settings SET retention_days=$2 WHERE organization_id=$1`, p.org, days); err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}()
	}
	if removed, err := purgeHealthProviderObservationsBatch(ctx, p.admin, p.org, 5000); err != nil || removed != 1 {
		t.Fatal("provider expiry ignored an irreversible retention reduction", removed, err)
	}
	var exact bool
	if err := p.admin.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(received_at>statement_timestamp()-interval '1 day') FROM public.health_provider_observations WHERE organization_id=$1`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("provider expiry removed the current policy-visible row", exact, err)
	}
}

func TestHealthProviderExpiryPinsOrganizationBeforeDeletingDerivedRows(t *testing.T) {
	p, _ := newHealthProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.health_provider_observations(organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses)
 VALUES($1,$2,'00000000-0000-0000-0000-000000000000',now()-interval '1 hour','synthetic-parent-lock',7,
 now()-interval '1 hour',now()+interval '1 day',now()-interval '1 second',1,2,3,4)`, p.org, p.device); err != nil {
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
	if _, err = tx.Exec(ctx, `SELECT 1 FROM public.organizations WHERE id=$1 FOR UPDATE`, p.org); err != nil {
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
		t.Fatal("expiry worker did not reach the held native organization lock")
	}
	var pinned int
	if err = tx.QueryRow(ctx, `SELECT 1 FROM public.health_provider_observations WHERE organization_id=$1 AND device_id=$2 FOR UPDATE NOWAIT`, p.org, p.device).Scan(&pinned); err != nil || pinned != 1 {
		t.Fatal("expiry deleted provider rows before pinning its audit organization", pinned, err)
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
