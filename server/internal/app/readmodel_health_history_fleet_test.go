package app

import (
	"context"
	"testing"
	"time"
)

func TestHealthHistoryFleetEightThousandDevicesTypedPreviousPeriod(t *testing.T) {
	p := newHealthHistoryFixture(t)
	ctx := context.Background()
	dayEnd := time.Now().UTC().Truncate(24 * time.Hour)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1,md5('health-history-fleet-device-'||n)::uuid,decode(md5('health-history-fleet-credential-'||n)||md5('health-history-fleet-credential-'||n),'hex'),
 'Synthetic historical fleet','test','test','approved' FROM generate_series(1,8000)n`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=configuration||'{"health_window_hours":1}'::jsonb,
 revision=revision+1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	tx, err := beginReadmodelWork(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = prepareHealthProviderPublication(ctx, tx, p.org); err != nil {
		t.Fatal(err)
	}
	for start := 1; start <= 8000; start += 500 {
		if _, err = tx.Exec(ctx, `INSERT INTO public.health_provider_observations
 (organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses,generation,stream,transition_at,window_start)
 SELECT $1,md5('health-history-fleet-device-'||n)::uuid,md5('health-history-fleet-report-'||n||'-'||r)::uuid,
 statement_timestamp()-interval '1 hour','synthetic-historical-fleet',7,$2::timestamptz-interval '180 hours'+r*interval '1 minute',
 statement_timestamp()+interval '1 day',statement_timestamp()+interval '1 day',1,2,3,4,2,0,statement_timestamp()+interval '1 day',
 $2::timestamptz-interval '180 hours'+r*interval '1 minute'-interval '30 seconds'
 FROM generate_series($3::integer,$4::integer)n CROSS JOIN generate_series(1,8)r`, p.org, dayEnd, start, start+499); err != nil {
			t.Fatal(start, err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if ready, err := certifyHealthProviderCoverage(ctx, p.admin, p.org); err != nil || !ready {
		t.Fatal(ready, err)
	}
	if _, err := p.admin.Exec(ctx, `VACUUM(ANALYZE) public.health_provider_observations`); err != nil {
		t.Fatal(err)
	}
	tx, err = tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	var providers, devices, network, dom, navigations, previous int64
	if err = tx.QueryRow(ctx, `SELECT count(*)::bigint,coalesce(sum(devices),0)::bigint,coalesce(sum(network),0)::bigint,
 coalesce(sum(dom),0)::bigint,coalesce(sum(navigations),0)::bigint,coalesce(sum(previous_prompts),0)::bigint
 FROM public.read_health_provider_history($1,$2,$3)`, p.org, dayEnd, dayEnd.Add(-8*24*time.Hour)).Scan(
		&providers, &devices, &network, &dom, &navigations, &previous); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(started)
	if providers != 1 || devices != 0 || network != 0 || dom != 0 || navigations != 0 || previous != 320000 {
		t.Fatal("historical fleet lost old inactive diagnostic contributions", providers, devices, network, dom, navigations, previous)
	}
	if elapsed > time.Second {
		t.Fatal("isolated typed historical regression exceeded one second", elapsed)
	}
	t.Logf("health_history_fleet devices=8000 typed_rows=64000 provider_keys=1 previous_prompts=320000 query_ms=%.3f warm_fixture=true direct_sql_seed=true live_ingestion=false full_month=false cold_storage=false sla_qualification=false", float64(elapsed)/float64(time.Millisecond))
}
