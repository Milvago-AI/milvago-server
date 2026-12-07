package app

import (
	"context"
	"testing"
	"time"
)

func seedHealthProviderReport(t *testing.T, p *projectionFixture, id string, at time.Time, providers string) {
	t.Helper()
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.detector_health(organization_id,device_id,id,received_at,expires_at,payload)
 VALUES($1,$2,$3,$4,$4::timestamptz+interval '3 days',jsonb_build_object('window_start',$4::timestamptz-interval '1 minute','window_end',$4::timestamptz,
 'catalog_revision',7,'providers',$5::jsonb,'candidates','[]'::jsonb))`, p.org, p.device, id, at, providers); err != nil {
		t.Fatal(err)
	}
}

func TestHealthProviderObservationsPublishAtomicallyAndReplaceChangedOrDeletedReports(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Minute)
	const first = "00000000-0000-0000-0000-000000000000"
	const second = "00000000-0000-0000-0000-000000000001"
	const bad = "00000000-0000-0000-0000-000000000002"
	providers := `[{"provider":"synthetic-a","navigations":5,"prompts_network":2,"prompts_dom":3,"responses_dom":4},{"provider":"synthetic-zero"}]`
	for _, id := range []string{first, second} {
		seedHealthProviderReport(t, p, id, at, providers)
	}
	seedHealthProviderReport(t, p, bad, at, `[{"provider":"synthetic-invalid","navigations":"image"}]`)
	assertRows := func(want int) {
		t.Helper()
		var count int
		if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.health_provider_observations WHERE organization_id=$1`, p.org).Scan(&count); err != nil || count != want {
			t.Fatal("normalized provider rows differ", count, want, err)
		}
	}
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, pool, p.org, 32, 32); err == nil || !pass.Deferred {
		t.Fatal("invalid retained provider payload was acknowledged", pass, err)
	}
	assertRows(0)
	assertHealthProjectionState(t, p, 3, 1, 0, 0)
	if _, err := p.admin.Exec(ctx, `UPDATE public.detector_health SET payload=jsonb_set(payload,'{providers}','[]'::jsonb)
 WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, bad); err != nil {
		t.Fatal(err)
	}
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, pool, p.org, 32, 32); err != nil || pass.Reports != 3 || pass.Completed != 1 {
		t.Fatal("normalized provider publication did not recover atomically", pass, err)
	}
	assertRows(4)
	var exact bool
	if err := p.admin.QueryRow(ctx, `SELECT count(*)=4 AND sum(navigations)=10 AND sum(network)=4 AND sum(dom)=6 AND sum(responses)=8
 AND bool_and(revision=7 AND window_end=$2 AND expires_at=$2::timestamptz+interval '3 days' AND until_at=expires_at)
 FROM public.health_provider_observations WHERE organization_id=$1`, p.org, at).Scan(&exact); err != nil || !exact {
		t.Fatal("normalized counters changed values or frozen deadlines", exact, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.detector_health SET payload=jsonb_set(payload,'{providers}','[{"provider":"synthetic-replaced","navigations":1}]'::jsonb)
 WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, first); err != nil {
		t.Fatal(err)
	}
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, pool, p.org, 32, 32); err != nil || pass.Reports != 1 {
		t.Fatal(pass, err)
	}
	assertRows(3)
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.detector_health WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, second); err != nil {
		t.Fatal(err)
	}
	assertRows(3)
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, pool, p.org, 32, 32); err != nil || pass.Reports != 1 {
		t.Fatal(pass, err)
	}
	assertRows(1)
	if err := p.admin.QueryRow(ctx, `SELECT provider='synthetic-replaced' AND report_id=$2 AND navigations=1 FROM public.health_provider_observations WHERE organization_id=$1`, p.org, first).Scan(&exact); err != nil || !exact {
		t.Fatal("replacement retained an old provider or removed another report", exact, err)
	}
}

func TestHealthProviderObservationsRejectUnknownCascadeBeforeAcknowledgingSourceDelete(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Minute)
	const id = "00000000-0000-0000-0000-000000000000"
	seedHealthProviderReport(t, p, id, at, `[{"provider":"synthetic-cascade","navigations":1}]`)
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, pool, p.org, 1, 1); err != nil || pass.Reports != 1 {
		t.Fatal(pass, err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE TABLE public.synthetic_health_provider_artifact(
 organization_id uuid,device_id uuid,report_id uuid,received_at timestamptz,provider text,
 FOREIGN KEY(organization_id,device_id,report_id,received_at,provider) REFERENCES public.health_provider_observations ON DELETE CASCADE);
 INSERT INTO public.synthetic_health_provider_artifact SELECT organization_id,device_id,report_id,received_at,provider FROM public.health_provider_observations`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TABLE IF EXISTS public.synthetic_health_provider_artifact`); err != nil {
			t.Error(err)
		}
	})
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.detector_health WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, id); err != nil {
		t.Fatal(err)
	}
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, pool, p.org, 1, 1); err == nil || !pass.Deferred {
		t.Fatal("unknown provider cascade was acknowledged", pass, err)
	}
	var preserved bool
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*)=1 FROM public.synthetic_health_provider_artifact)
 AND (SELECT count(*)=1 FROM public.health_provider_observations)
 AND (SELECT count(*)=1 FROM public.health_projection_work WHERE organization_id=$1)`, p.org).Scan(&preserved); err != nil || !preserved {
		t.Fatal("provider cascade failure deleted artifacts or report work", preserved, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP TABLE public.synthetic_health_provider_artifact`); err != nil {
		t.Fatal(err)
	}
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, pool, p.org, 1, 1); err != nil || pass.Completed != 1 {
		t.Fatal(pass, err)
	}
	var count int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.health_provider_observations`).Scan(&count); err != nil || count != 0 {
		t.Fatal("deleted report retained normalized provider data", count, err)
	}
}

func TestHealthProviderObservationsRetirementCommitsAtMostFiveThousandRoots(t *testing.T) {
	p, _ := newHealthProjectionFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1097)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.health_provider_observations(organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses)
 SELECT $1,$2,md5('retired-provider-'||n)::uuid,$3::timestamptz,'synthetic-retired',7,$3::timestamptz,$3::timestamptz+interval '1 day',$3::timestamptz+interval '1 day',1,2,3,4
 FROM generate_series(1,5001)n`, p.org, p.device, day.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	for n, want := range []int64{5000, 1, 0} {
		tx, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer rollbackReadmodelWork(tx)
			if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
				t.Fatal(err)
			}
			ready, removed, err := retireHealthProjectionRange(ctx, tx, p.org, day, day.AddDate(0, 0, 1))
			if err != nil || removed != want || ready != (n == 2) {
				t.Fatal("provider retirement exceeded or lost its committed root budget", n, ready, removed, want, err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}()
	}
	var exact bool
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*)=0 FROM public.health_provider_observations WHERE organization_id=$1)
 AND (SELECT sum((details->>'health_provider_observations')::bigint)=5001 FROM public.audit WHERE organization_id=$1 AND details ? 'health_provider_observations')`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("provider retirement custody/audit differ", exact, err)
	}
}

func TestHealthProviderObservationIndexesPrepareOneLeafBeforeResumingInitialization(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Minute)
	seedHealthProviderReport(t, p, "00000000-0000-0000-0000-000000000000", at, `[{"provider":"synthetic-online","navigations":1}]`)
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, pool, p.org, 1, 1); err != nil || pass.Reports != 1 {
		t.Fatal(pass, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP INDEX public.health_provider_observations_retirement,public.health_provider_observations_expiry,
 public.health_provider_observations_transition,public.health_provider_observations_generation,public.health_provider_observations_history`); err != nil {
		t.Fatal(err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = initializeHealthProviderObservations(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		rollbackReadmodelWork(tx)
		t.Fatal("existing provider history rebuilt an index inside an activation transaction")
	}
	rollbackReadmodelWork(tx)
	for _, profile := range []string{"health_provider_retirement", "health_provider_expiry", "health_provider_transition", "health_provider_generation", "health_provider_history"} {
		if pass, err := prepareReadmodelWorkIndexBatch(ctx, p.a.db, profile); err == nil || pass.Ready || pass.Built {
			t.Fatal("runtime prepared a private provider index", pass, err)
		}
		for n := range 16 {
			if pass, err := prepareReadmodelWorkIndexBatch(ctx, p.admin, profile); err != nil || !pass.Built || !pass.Attached || pass.Ready {
				t.Fatal("provider index did not build exactly one native hash leaf", n, pass, err)
			}
		}
		if pass, err := prepareReadmodelWorkIndexBatch(ctx, p.admin, profile); err != nil || !pass.Ready || pass.Built || pass.Attached {
			t.Fatal("provider index did not resume at ready", pass, err)
		}
	}
	// Real preparation entry must also discover and repair a missing live index.
	if _, err = p.admin.Exec(ctx, `DROP INDEX public.health_provider_observations_expiry`); err != nil {
		t.Fatal(err)
	}
	if err = prepareExistingHealthProviderIndexes(ctx, p.admin); err != nil {
		t.Fatal(err)
	}
	tx, err = p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeHealthProviderObservations(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("online preparation did not permit guarded initialization", err)
	}
	var exact bool
	if err = tx.QueryRow(ctx, `SELECT count(*)=1 AND sum(navigations)=1 FROM public.health_provider_observations WHERE organization_id=$1`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("provider index preparation changed serving data", exact, err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestHealthProviderObservationsPublishAndDeleteThirtyTwoDenseReports(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Minute)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1,md5('dense-health-provider-device-'||n)::uuid,decode(md5('dense-health-provider-credential-'||n)||md5('dense-health-provider-credential-'||n),'hex'),
 'Synthetic dense provider host','test','test','approved' FROM generate_series(1,32)n`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.detector_health(organization_id,device_id,id,received_at,expires_at,payload)
 SELECT $1,md5('dense-health-provider-device-'||n)::uuid,md5('dense-health-provider-report-'||n)::uuid,$2,$2::timestamptz+interval '3 days',
 jsonb_build_object('window_start',$2::timestamptz-interval '1 minute','window_end',$2::timestamptz,'catalog_revision',9223372036854775807,
 'providers',(SELECT jsonb_agg(jsonb_build_object('provider','synthetic-dense-'||c,'navigations',1000000,'prompts_network',1000000,'prompts_dom',1000000,'responses_dom',1000000)) FROM generate_series(1,128)c),
 'candidates','[]'::jsonb) FROM generate_series(1,32)n`, p.org, at); err != nil {
		t.Fatal(err)
	}
	makeHealthProjectionDue(t, p)
	started := time.Now()
	if pass, err := processHealthProjectionMany(ctx, pool, p.org, 32, 32); err != nil || pass.Claimed != 32 || pass.Reports != 32 || pass.Completed != 32 || pass.Candidates != 0 {
		t.Fatal("dense provider publication lost its report/hour budget", pass, err)
	}
	publication := time.Since(started)
	var exact bool
	if err := p.admin.QueryRow(ctx, `SELECT count(*)=4096 AND count(DISTINCT device_id)=32
 AND sum(navigations)=4096000000 AND sum(network)=4096000000 AND sum(dom)=4096000000 AND sum(responses)=4096000000
 AND bool_and(revision=9223372036854775807) FROM public.health_provider_observations WHERE organization_id=$1`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("dense provider publication lost rows, counters or revision precision", exact, err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.detector_health WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	makeHealthProjectionDue(t, p)
	started = time.Now()
	if pass, err := processHealthProjectionMany(ctx, pool, p.org, 32, 32); err != nil || pass.Reports != 32 || pass.Completed != 32 {
		t.Fatal("dense provider removal lost its report/hour budget", pass, err)
	}
	removal := time.Since(started)
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*)=0 FROM public.health_provider_observations WHERE organization_id=$1)
 AND (SELECT count(*)=0 FROM public.health_projection_work WHERE organization_id=$1)
 AND (SELECT count(*)=32 FROM public.ingest_registry WHERE organization_id=$1 AND family='health')`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("dense provider deletion lost derived cleanup or opaque receipts", exact, err)
	}
	t.Logf("health_dense_provider_publication devices=32 reports=32 providers_per_report=128 normalized_rows=4096 publication_ms=%.3f removal_ms=%.3f live_ingestion=false cold_storage=false sla_qualification=false", float64(publication)/float64(time.Millisecond), float64(removal)/float64(time.Millisecond))
}
