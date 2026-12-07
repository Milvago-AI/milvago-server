package app

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestDeviceRateReadinessRejectsChangedBodiesAndPermissions(t *testing.T) {
	f := newOutageFixture(t)
	ctx := context.Background()
	role := pgx.Identifier{f.f.a.config.RuntimeRole}.Sanitize()
	assertReady := func(t *testing.T, want bool) {
		t.Helper()
		var ready bool
		if err := f.f.a.db.QueryRow(ctx, `SELECT public.device_rate_ready($1)`, runtimeSchemaVersion).Scan(&ready); err != nil || ready != want {
			t.Fatal("device admission readiness disagrees with its actual storage", ready, want, err)
		}
		response := httptest.NewRecorder()
		f.f.a.ready(response, httptest.NewRequest("GET", "/health/ready", nil))
		wantStatus := 503
		if want {
			wantStatus = 200
		}
		if response.Code != wantStatus {
			t.Fatal("API probe concealed incompatible device admission", response.Code, wantStatus)
		}
	}
	assertReady(t, true)
	if err := f.f.a.checkDeviceRate(ctx, f.f.org, f.device, hash(f.credential), "/v2/heartbeat"); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []struct{ name, sql, cleanup string }{
		{"missing", `DROP FUNCTION public.consume_device_rate_batch(uuid,uuid[],bytea[],text[])`, ""},
		{"public_execute", `GRANT EXECUTE ON FUNCTION public.consume_device_rate_batch(uuid,uuid[],bytea[],text[]) TO PUBLIC`, ""},
		{"revoked_execute", `REVOKE ALL ON FUNCTION public.consume_device_rate_batch(uuid,uuid[],bytea[],text[]) FROM ` + role, ""},
		{"unsafe_search_path", `ALTER FUNCTION public.consume_device_rate_batch(uuid,uuid[],bytea[],text[]) SET search_path=public,pg_catalog`, ""},
		{"changed_body", `CREATE OR REPLACE FUNCTION public.consume_device_rate_batch(p_org uuid,p_devices uuid[],p_digests bytea[],p_routes text[]) RETURNS smallint[] LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path=pg_catalog AS $f$ BEGIN RETURN ARRAY[1::smallint]; END $f$`, ""},
		{"scalar_plan_policy", `ALTER FUNCTION public.consume_device_rate_budget(uuid,uuid,bytea,text) SET plan_cache_mode=force_generic_plan`, ""},
		{"overload", `CREATE FUNCTION public.consume_device_rate_batch(text) RETURNS smallint LANGUAGE sql AS 'SELECT 1::smallint'; REVOKE ALL ON FUNCTION public.consume_device_rate_batch(text) FROM PUBLIC`, `DROP FUNCTION public.consume_device_rate_batch(text)`},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			if _, err := f.f.admin.Exec(ctx, mutation.sql); err != nil {
				t.Fatal(err)
			}
			assertReady(t, false)
			if err := f.f.a.OpenServingPools(ctx); err == nil {
				f.f.a.CloseServingPools()
				t.Fatal("API startup accepted incompatible admission storage")
			}
			if f.f.a.readDB != nil || f.f.a.ingestDB != nil || f.f.a.deviceRates != nil {
				t.Fatal("failed readiness leaked serving pools or workers")
			}
			if mutation.cleanup != "" {
				if _, err := f.f.admin.Exec(ctx, mutation.cleanup); err != nil {
					t.Fatal(err)
				}
			}
			tx, err := f.f.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if err = initializeDeviceRates(ctx, tx, role); err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			assertReady(t, true)
		})
	}
	var hits int
	if err := f.f.admin.QueryRow(ctx, `SELECT hits FROM public.device_rate_counters WHERE organization_id=$1 AND device_id=$2 AND route='/v2/heartbeat'`, f.f.org, f.device).Scan(&hits); err != nil || hits != 1 {
		t.Fatal("admission contract repair refunded existing quota", hits, err)
	}
}
