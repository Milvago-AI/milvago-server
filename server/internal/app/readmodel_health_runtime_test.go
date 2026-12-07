package app

import (
	"context"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestHealthMaintenanceConfigurationLoadsOnlyDedicatedCredential(t *testing.T) {
	t.Setenv("MILVAGO_ROLE", RoleHealthMaintenance)
	t.Setenv("EDITION", Edition)
	t.Setenv("HEALTH_MAINTENANCE_DATABASE_URL", "postgres://synthetic-owner:synthetic-only@127.0.0.1/synthetic")
	for _, name := range []string{"SESSION_KEY", "CONTENT_KEY", "CONTENT_KEYS", "POLICY_SIGNING_KEY", "DATABASE_URL", "MIGRATION_DATABASE_URL", "OIDC_CLIENT_SECRET"} {
		t.Setenv(name, "deliberately-invalid-unused")
	}
	c, err := LoadConfig()
	if err != nil || c.ProcessRole() != RoleHealthMaintenance || c.MigrationURL != "postgres://synthetic-owner:synthetic-only@127.0.0.1/synthetic" || c.ServesAPI() || c.RunsMigrations() {
		t.Fatal("health worker loaded serving responsibilities", err)
	}
	if c.DatabaseURL != "" || c.Listen != "" || c.Issuer != "" || c.ClientSecret != "" || c.SessionCipher != nil || len(c.ContentKeys) != 0 || len(c.SigningKey) != 0 {
		t.Fatal("health worker retained unrelated credentials or keys")
	}
	t.Setenv("HEALTH_MAINTENANCE_DATABASE_URL", "")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("health worker fell back to another credential")
	}
}

func TestHealthMaintenanceAggregateInstallerResumesWithoutChangingServingData(t *testing.T) {
	p := newHealthReadFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Minute)
	seedHealthProviderReport(t, p, "00000000-0000-0000-0000-000000000000", at, `[{"provider":"synthetic-resumed-health","navigations":3}]`)
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, p.admin, p.org, 32, 32); err != nil || pass.Reports != 1 {
		t.Fatal(pass, err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for range 2 {
		if err = initializeReadmodelHealthAggregate(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal("aggregate installer could not resume native storage", err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertHealthReadCounters(t, p, 24, [7]int64{1, 1, 3, 0, 0, 0, 0})
}

func TestHealthMaintenanceProcessPublishesThroughOneConnectionAndStops(t *testing.T) {
	p := newHealthHistoryFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	at := time.Now().UTC().Add(-time.Minute)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.detector_health(organization_id,device_id,id,received_at,payload)
 SELECT $1,$2,md5('health-worker-source-'||n)::uuid,$3,jsonb_build_object('window_start',$3::timestamptz-interval '1 minute',
 'window_end',$3::timestamptz,'catalog_revision',7,'candidates','[]'::jsonb,
 'providers',jsonb_build_array(jsonb_build_object('provider','synthetic-worker-health','navigations',1))) FROM generate_series(1,70)n`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	makeHealthProjectionDue(t, p)
	done := make(chan error, 1)
	go func() {
		done <- RunHealthMaintenance(ctx, Config{Role: RoleHealthMaintenance, MigrationURL: p.admin.Config().ConnConfig.ConnString()}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error("health worker failed graceful cancellation", err)
			}
		case <-time.After(6 * time.Second):
			t.Error("health worker did not release its owner connection")
		}
	}()
	for {
		var ready bool
		if err := p.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.health_projection_work WHERE organization_id=$1)
 AND (SELECT count(*)=70 AND bool_and(generation=1 AND stream=1) FROM public.health_provider_observations WHERE organization_id=$1)
 AND (SELECT count(*)=1 AND sum(current_reports)=70 AND sum(navigations)=70 FROM public.health_provider_totals WHERE organization_id=$1)`, p.org).Scan(&ready); err != nil {
			t.Fatal(err)
		}
		if ready {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("real health worker did not publish all bounded pages", ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	var connections int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE application_name='milvago-health-maintenance'`).Scan(&connections); err != nil || connections != 1 {
		t.Fatal("health worker exceeded its connection budget", connections, err)
	}
	assertHealthReadCounters(t, p, 24, [7]int64{1, 1, 70, 0, 0, 0, 0})
}

func TestHealthMaintenanceReadinessRequiresCompleteProtocol(t *testing.T) {
	p := newHealthHistoryFixture(t)
	ctx := context.Background()
	if ready, err := healthMaintenanceStorageReady(ctx, p.admin); err != nil || !ready {
		t.Fatal("complete health protocol did not become ready", ready, err)
	}
	for _, mutation := range [][2]string{
		{`ALTER FUNCTION public.read_health_provider_history(uuid,timestamptz,timestamptz) RENAME TO synthetic_missing_health_history`, `ALTER FUNCTION public.synthetic_missing_health_history(uuid,timestamptz,timestamptz) RENAME TO read_health_provider_history`},
		{`ALTER TABLE public.health_projection_backfills RENAME TO synthetic_missing_health_backfills`, `ALTER TABLE public.synthetic_missing_health_backfills RENAME TO health_projection_backfills`},
		{`ALTER TABLE public.detector_health DISABLE TRIGGER health_projection_report_queue`, `ALTER TABLE public.detector_health ENABLE TRIGGER health_projection_report_queue`},
	} {
		func() {
			if _, err := p.admin.Exec(ctx, mutation[0]); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := p.admin.Exec(ctx, mutation[1]); err != nil {
					t.Error(err)
				}
			}()
			if ready, err := healthMaintenanceStorageReady(ctx, p.admin); err != nil || ready {
				t.Fatal("partial health protocol admitted a maintenance process", ready, err)
			}
		}()
	}
}

func TestHealthMaintenanceBurstBoundsCommittedPagesAndYieldsToClock(t *testing.T) {
	const pageSize, maximumPages = 48, 8
	const sourceCount = (maximumPages + 1) * pageSize
	p := newHealthHistoryFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Minute)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1,md5('health-burst-device-'||n)::uuid,decode(md5('health-burst-credential-'||n)||md5('health-burst-credential-'||n),'hex'),
 'Synthetic bounded burst','test','test','approved' FROM generate_series(1,$2::integer)n`, p.org, sourceCount); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.detector_health(organization_id,device_id,id,received_at,payload)
 SELECT $1,md5('health-burst-device-'||n)::uuid,md5('health-burst-report-'||n)::uuid,$2,
 jsonb_build_object('window_start',$2::timestamptz-interval '1 minute','window_end',$2::timestamptz,'catalog_revision',7,
 'candidates','[]'::jsonb,'providers',jsonb_build_array(jsonb_build_object('provider','synthetic-burst','navigations',1)))
 FROM generate_series(1,$3::integer)n`, p.org, at, sourceCount); err != nil {
		t.Fatal(err)
	}
	makeHealthProjectionDue(t, p)
	if changed, err := processHealthProjectionBurst(ctx, p.admin, p.org, maximumPages); err != nil || !changed {
		t.Fatal("bounded catchup made no committed progress", changed, err)
	}
	var published, queued, reports, devices, navigations int64
	if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.health_provider_observations WHERE organization_id=$1),
 (SELECT count(*) FROM public.health_projection_work WHERE organization_id=$1),
 (SELECT coalesce(sum(current_reports),0) FROM public.health_provider_totals WHERE organization_id=$1),
 (SELECT coalesce(sum(devices_reporting),0) FROM public.health_provider_totals WHERE organization_id=$1),
 (SELECT coalesce(sum(navigations),0) FROM public.health_provider_totals WHERE organization_id=$1)`, p.org).Scan(
		&published, &queued, &reports, &devices, &navigations); err != nil || published < pageSize || published > maximumPages*pageSize || published%pageSize != 0 || queued != sourceCount-published || reports != published || devices != published || navigations != published {
		t.Fatal("publication burst exhausted or partially acknowledged its queue", published, queued, reports, devices, navigations, err)
	}
	tx := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `INSERT INTO public.health_provider_observations
 (organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses,generation,stream,transition_at)
 VALUES($1,$2,md5('health-burst-clock')::uuid,statement_timestamp()-interval '1 hour','synthetic-burst-clock',7,
 statement_timestamp()-interval '3 days',statement_timestamp()+interval '1 day',statement_timestamp()+interval '1 day',
 1,2,3,4,1,1,statement_timestamp()-interval '1 second')`, p.org, p.device); err != nil {
		rollbackReadmodelWork(tx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if changed, err := processHealthMaintenanceStage(ctx, p.admin, p.org, 2); err != nil || !changed {
		t.Fatal("pending source backlog starved clock maintenance", changed, err)
	}
	var exact bool
	if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*)=1 AND sum(current_reports)=0 AND sum(previous_reports)=1 AND sum(previous_prompts)=5
 FROM public.health_provider_totals WHERE organization_id=$1 AND provider='synthetic-burst-clock')
 AND (SELECT count(*)=$2 FROM public.health_projection_work WHERE organization_id=$1)
 AND (SELECT count(*)=$3 FROM public.detector_health WHERE organization_id=$1)`, p.org, queued, sourceCount).Scan(&exact); err != nil || !exact {
		t.Fatal("clock work changed pending source custody or lost its contribution", exact, err)
	}
}

func TestHealthMaintenanceProcessRejectsRuntimeProjectorAndReadOnlyCredentials(t *testing.T) {
	p := newHealthReadFixture(t)
	for _, principal := range []string{"milvago_runtime", "milvago_projector"} {
		dsn, err := url.Parse(p.admin.Config().ConnConfig.ConnString())
		if err != nil {
			t.Fatal(err)
		}
		secret := "fixture-runtime"
		if principal == "milvago_projector" {
			secret = "fixture-projector"
		}
		dsn.User = url.UserPassword(principal, secret)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err = RunHealthMaintenance(ctx, Config{Role: RoleHealthMaintenance, MigrationURL: dsn.String()}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		cancel()
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Fatal("health worker admitted restricted credential or disclosed DSN", principal, err)
		}
	}
	dsn, err := url.Parse(p.admin.Config().ConnConfig.ConnString())
	if err != nil {
		t.Fatal(err)
	}
	query := dsn.Query()
	query.Set("default_transaction_read_only", "on")
	dsn.RawQuery = query.Encode()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err = RunHealthMaintenance(ctx, Config{Role: RoleHealthMaintenance, MigrationURL: dsn.String()}, nil); err == nil {
		t.Fatal("health worker admitted read-only owner")
	}
}
