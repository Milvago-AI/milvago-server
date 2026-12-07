package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestHealthProviderReadActualAPIUsesOverlayAndRefusesPartialInstallation(t *testing.T) {
	p := newHealthReadFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Minute)
	seedHealthProviderReport(t, p, "00000000-0000-0000-0000-000000000000", at,
		`[{"provider":"synthetic-api-health","navigations":5,"prompts_network":2,"prompts_dom":3,"responses_dom":4}]`)
	response := p.call("GET", "/api/detection/health", nil, "")
	if response.Code != 200 {
		t.Fatal("actual health API did not serve pending source overlay", response.Code, response.Body.String())
	}
	var body struct {
		Items []struct {
			Provider    string `json:"provider"`
			Navigations int64  `json:"navigations"`
			Devices     int64  `json:"devices"`
		}
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body.Items) != 1 || body.Items[0].Provider != "synthetic-api-health" || body.Items[0].Navigations != 5 || body.Items[0].Devices != 1 {
		t.Fatal("health API changed its exact provider response", body, err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER FUNCTION public.read_health_provider_totals(uuid,integer) RENAME TO synthetic_disabled_health_reader`); err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if _, err := p.admin.Exec(ctx, `ALTER FUNCTION public.synthetic_disabled_health_reader(uuid,integer) RENAME TO read_health_provider_totals`); err != nil {
				t.Error(err)
			}
		}()
		response := p.call("GET", "/api/detection/health", nil, "")
		if response.Code != 503 || response.Header().Get("Retry-After") != "2" || !strings.Contains(response.Body.String(), "readmodel_not_ready") || strings.Contains(response.Body.String(), "synthetic-api-health") {
			t.Fatal("partial aggregate installation fell back to raw data or returned a partial response", response.Code, response.Header(), response.Body.String())
		}
	}()
	response = p.call("GET", "/api/detection/health", nil, "")
	if response.Code != 200 {
		t.Fatal("health API did not recover after full reader restoration", response.Code, response.Body.String())
	}
	if _, err := p.admin.Exec(ctx, `ALTER FUNCTION public.health_provider_state(timestamptz,timestamptz,timestamptz,timestamptz,timestamptz,integer,integer,timestamptz) RENAME TO synthetic_disabled_health_state`); err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if _, err := p.admin.Exec(ctx, `ALTER FUNCTION public.synthetic_disabled_health_state(timestamptz,timestamptz,timestamptz,timestamptz,timestamptz,integer,integer,timestamptz) RENAME TO health_provider_state`); err != nil {
				t.Error(err)
			}
		}()
		response := p.call("GET", "/api/detection/health", nil, "")
		if response.Code != 503 || response.Header().Get("Retry-After") != "2" || !strings.Contains(response.Body.String(), "readmodel_not_ready") {
			t.Fatal("missing classification arithmetic fell back to raw data or incomplete serving", response.Code, response.Body.String())
		}
		if pass, err := processHealthProjectionMany(ctx, p.admin, p.org, 32, 32); err == nil || pass.Reports != 0 || pass.Completed != 0 {
			t.Fatal("missing arithmetic entry acknowledged raw source work", pass, err)
		}
		var pending int
		if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.health_projection_work WHERE organization_id=$1`, p.org).Scan(&pending); err != nil || pending != 1 {
			t.Fatal("partial arithmetic protocol lost queued custody", pending, err)
		}
	}()
	response = p.call("GET", "/api/detection/health", nil, "")
	if response.Code != 200 {
		t.Fatal("health API did not recover after arithmetic restoration", response.Code, response.Body.String())
	}
}

func TestHealthProviderReadRequiresPrivacyAndEveryNativeProducer(t *testing.T) {
	p := newHealthReadFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	err = tx.QueryRow(ctx, `SELECT count(*) FROM public.read_health_provider_totals($1,24)`, p.org).Scan(&count)
	pgerr, ok := err.(*pgconn.PgError)
	rollbackReadmodelWork(tx)
	if !ok || pgerr.Code != "42501" {
		t.Fatal("health aggregate read bypassed complete privacy chain", err)
	}
	for _, relation := range []string{"milvago_storage.health_provider_observations_h00", "milvago_storage.health_provider_device_totals_h00", "public.detector_health"} {
		trigger := "health_observations_delete"
		if relation == "milvago_storage.health_provider_device_totals_h00" {
			trigger = "health_device_totals_delete"
		}
		if relation == "public.detector_health" {
			trigger = "health_projection_report_queue"
		}
		if _, err := p.admin.Exec(ctx, `ALTER TABLE `+relation+` DISABLE TRIGGER `+trigger); err != nil {
			t.Fatal(err)
		}
		func() {
			defer func() {
				if _, err := p.admin.Exec(ctx, `ALTER TABLE `+relation+` ENABLE TRIGGER `+trigger); err != nil {
					t.Error(err)
				}
			}()
			tx, err := tenantTx(ctx, p.a.db, p.org)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
				t.Fatal(err)
			}
			err = tx.QueryRow(ctx, `SELECT count(*) FROM public.read_health_provider_totals($1,24)`, p.org).Scan(&count)
			pgerr, ok := err.(*pgconn.PgError)
			if !ok || pgerr.Code != "55000" || pgerr.ConstraintName != "milvago_health_not_ready" {
				t.Fatal("health serving ignored missing native producer", relation, err)
			}
		}()
	}
	assertHealthReadCounters(t, p, 24, [7]int64{})
}

func newHealthReadFixture(t *testing.T) *projectionFixture {
	t.Helper()
	p := newHealthProviderBackfillFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for range 2 {
		if err = initializeReadmodelHealthRead(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE public.settings SET retention_days=1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION IF EXISTS public.read_health_provider_history(uuid,timestamptz,timestamptz);
 DROP FUNCTION public.read_health_provider_totals(uuid,integer)`); err != nil {
			t.Error(err)
		}
	})
	for range 2 {
		day, err := nextHealthProviderBackfillDay(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		if pass, err := enqueueHealthProviderBackfill(ctx, p.admin, p.org, day); err != nil || !pass.Complete || pass.Reports != 0 {
			t.Fatal(pass, err)
		}
	}
	if ready, err := certifyHealthProviderCoverage(ctx, p.admin, p.org); err != nil || !ready {
		t.Fatal(ready, err)
	}
	return p
}

func assertHealthReadCounters(t *testing.T, p *projectionFixture, hours int, want [7]int64) {
	t.Helper()
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
		t.Fatal(err)
	}
	var got [7]int64
	err = tx.QueryRow(ctx, `SELECT count(*)::bigint,coalesce(sum(devices),0)::bigint,coalesce(sum(navigations),0)::bigint,
 coalesce(sum(network),0)::bigint,coalesce(sum(dom),0)::bigint,coalesce(sum(responses),0)::bigint,
 coalesce(sum(previous_prompts),0)::bigint FROM public.read_health_provider_totals($1,$2)`, p.org, hours).Scan(
		&got[0], &got[1], &got[2], &got[3], &got[4], &got[5], &got[6])
	if err != nil || got != want {
		t.Fatal("health serving overlay differs", got, want, err)
	}
}

func TestHealthProviderReadSourceOverlayKeepsDistinctDevicesAndDoesNotAcknowledge(t *testing.T) {
	p := newHealthReadFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Minute)
	assertHealthReadCounters(t, p, 24, [7]int64{})
	const first = "00000000-0000-0000-0000-000000000000"
	const second = "00000000-0000-0000-0000-000000000001"
	seedHealthProviderReport(t, p, first, at, `[{"provider":"synthetic-read","navigations":5,"prompts_network":2,"prompts_dom":3,"responses_dom":4}]`)
	seedHealthProviderReport(t, p, second, at, `[{"provider":"synthetic-read"}]`)
	assertHealthReadCounters(t, p, 24, [7]int64{1, 1, 5, 2, 3, 4, 0})
	var exact bool
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*)=2 FROM public.health_projection_work WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.health_provider_observations WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.health_provider_totals WHERE organization_id=$1)`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("read overlay mutated publication state", exact, err)
	}
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, p.admin, p.org, 32, 32); err != nil || pass.Reports != 2 {
		t.Fatal(pass, err)
	}
	assertHealthReadCounters(t, p, 24, [7]int64{1, 1, 5, 2, 3, 4, 0})
	if _, err := p.admin.Exec(ctx, `UPDATE public.detector_health SET payload=jsonb_set(payload,'{providers}','[{"provider":"synthetic-read"}]'::jsonb)
 WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, first); err != nil {
		t.Fatal(err)
	}
	assertHealthReadCounters(t, p, 24, [7]int64{1, 0, 0, 0, 0, 0, 0})
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.detector_health WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, first); err != nil {
		t.Fatal(err)
	}
	assertHealthReadCounters(t, p, 24, [7]int64{1, 0, 0, 0, 0, 0, 0})
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.detector_health WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, second); err != nil {
		t.Fatal(err)
	}
	assertHealthReadCounters(t, p, 24, [7]int64{})
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, p.admin, p.org, 32, 32); err != nil || pass.Reports != 2 {
		t.Fatal(pass, err)
	}
	assertHealthReadCounters(t, p, 24, [7]int64{})
}

func TestHealthProviderReadClockOverlayMovesAndExpiresWithoutPublisherMutation(t *testing.T) {
	p := newHealthReadFixture(t)
	ctx := context.Background()
	tx := beginHealthTotalsOwnerWork(t, p)
	if _, err := tx.Exec(ctx, `INSERT INTO public.health_provider_observations
 (organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses,generation,stream,transition_at)
 VALUES($1,$2,'00000000-0000-0000-0000-000000000000',now()-interval '1 hour','synthetic-clock-read',7,
 now()-interval '3 days',now()+interval '1 day',now()+interval '1 day',2,3,4,5,1,1,now()-interval '1 second')`, p.org, p.device); err != nil {
		rollbackReadmodelWork(tx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertHealthReadCounters(t, p, 24, [7]int64{1, 0, 0, 0, 0, 0, 7})
	tx = beginHealthTotalsOwnerWork(t, p)
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 1, 1, 0, 2, 0})
	if _, err := tx.Exec(ctx, `UPDATE public.health_provider_observations SET until_at=statement_timestamp()-interval '1 second'
 WHERE organization_id=$1`, p.org); err != nil {
		rollbackReadmodelWork(tx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertHealthReadCounters(t, p, 24, [7]int64{})
}

func TestHealthProviderReadRejectsOversizedDirtyPageAndPolicyMismatch(t *testing.T) {
	p := newHealthReadFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Minute)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.detector_health(organization_id,device_id,id,received_at,payload)
 SELECT $1,$2,md5('health-overlay-bound-'||n)::uuid,$3,jsonb_build_object('window_start',$3::timestamptz-interval '1 minute',
 'window_end',$3::timestamptz,'providers','[]'::jsonb,'candidates','[]'::jsonb) FROM generate_series(1,33)n`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	reject := func(hours int) {
		t.Helper()
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
			t.Fatal(err)
		}
		rows, err := tx.Query(ctx, `SELECT * FROM public.read_health_provider_totals($1,$2)`, p.org, hours)
		if err == nil {
			for rows.Next() {
			}
			err = rows.Err()
			rows.Close()
		}
		pgerr, ok := err.(*pgconn.PgError)
		if !ok || pgerr.Code != "55000" || pgerr.ConstraintName != "milvago_health_not_ready" {
			t.Fatal("health serving returned partial or untyped state", err)
		}
	}
	reject(24)
	reject(48)
}
