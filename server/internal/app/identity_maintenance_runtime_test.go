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

func TestIdentityMaintenanceConfigurationLoadsOnlyDedicatedOwnerCredential(t *testing.T) {
	t.Setenv("MILVAGO_ROLE", RoleIdentityMaintenance)
	t.Setenv("EDITION", Edition)
	t.Setenv("IDENTITY_MAINTENANCE_DATABASE_URL", "postgres://synthetic-owner:synthetic-only@127.0.0.1/synthetic")
	t.Setenv("MILVAGO_IDENTITY_MAINTENANCE_BATCH", "500")
	t.Setenv("SESSION_KEY", "deliberately-invalid-unused")
	t.Setenv("CONTENT_KEY", "deliberately-invalid-unused")
	t.Setenv("CONTENT_KEYS", "deliberately-invalid-unused")
	t.Setenv("POLICY_SIGNING_KEY", "deliberately-invalid-unused")
	t.Setenv("DATABASE_URL", "synthetic-unused-runtime")
	t.Setenv("MIGRATION_DATABASE_URL", "synthetic-unused-migration")
	t.Setenv("OIDC_CLIENT_SECRET", "synthetic-unused-identity-secret")
	c, err := LoadConfig()
	if err != nil || c.ProcessRole() != RoleIdentityMaintenance || c.MigrationURL != "postgres://synthetic-owner:synthetic-only@127.0.0.1/synthetic" || c.IdentityMaintenanceBatch != 500 || c.ServesAPI() || c.RunsMigrations() {
		t.Fatal("maintenance configuration loaded unrelated process responsibilities", err)
	}
	if c.DatabaseURL != "" || c.Listen != "" || c.Issuer != "" || c.ClientSecret != "" || c.SessionCipher != nil || len(c.ContentKeys) != 0 || len(c.SigningKey) != 0 {
		t.Fatal("keyless maintenance retained serving or identity secrets")
	}
	for _, value := range []string{"0", "-1", "5001", "NaN", "1.5", "2147483648", "image/png"} {
		t.Setenv("MILVAGO_IDENTITY_MAINTENANCE_BATCH", value)
		if _, err := LoadConfig(); err == nil {
			t.Fatal("invalid batch admitted", value)
		}
	}
	t.Setenv("MILVAGO_IDENTITY_MAINTENANCE_BATCH", "1")
	t.Setenv("IDENTITY_MAINTENANCE_DATABASE_URL", "")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("maintenance fell back to another process credential")
	}
}

func TestIdentityMaintenanceProcessRunsLocalErasureWithinOneConnectionAndStops(t *testing.T) {
	p := newIdentityMaintenanceScanFixture(t)
	initializeFixtureIdentityAuxiliary(t, p)
	recordFixtureIdentityBinding(t, p, p.subject)
	requireHTTP(t, p.as("owner", "POST", "/api/shadow/filters", map[string]any{
		"name": "Synthetic scheduled erasure filter", "criteria": map[string]any{"actor_id": []string{p.subject}},
	}), 201)
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.aggregate_reports(organization_id,week_start,configuration_revision,k,report,expires_at)
 VALUES($1,$2,1,5,'{"cells":[]}',clock_timestamp()+interval '365 days')`, p.org, weekStart(time.Now().UTC()).AddDate(0, 0, -14)); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, p.as("owner", "DELETE", "/api/subjects/"+p.subject, nil), 202)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := Config{Role: RoleIdentityMaintenance, MigrationURL: p.admin.Config().ConnConfig.ConnString(), IdentityMaintenanceBatch: 1}
	done := make(chan error, 1)
	go func() { done <- RunIdentityMaintenance(ctx, c, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error("maintenance process failed graceful cancellation", err)
			}
		case <-time.After(6 * time.Second):
			t.Error("maintenance process did not release its connection")
		}
	}()
	var committed string
	for {
		var phase string
		var released, auxiliary bool
		if err := p.admin.QueryRow(ctx, `SELECT phase,lease_until<=clock_timestamp(),to_jsonb(j)::text,
 EXISTS(SELECT 1 FROM public.identity_erasure_auxiliary_progress a WHERE a.organization_id=j.organization_id AND a.subject_id=j.subject_id
 AND a.job_id=j.job_id AND a.reports_complete AND a.filters_complete)
 FROM public.conversation_erasure_jobs j WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&phase, &released, &committed, &auxiliary); err != nil {
			t.Fatal(err)
		}
		if phase == "other_artifacts" && released && auxiliary {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("real maintenance process did not advance local erasure")
		case <-time.After(20 * time.Millisecond):
		}
	}
	var connections int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE application_name='milvago-identity-maintenance'`).Scan(&connections); err != nil || connections != 1 {
		t.Fatal("maintenance process exceeded or lost its one-connection budget", connections, err)
	}
	var removed bool
	if err := p.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.aggregate_reports WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.shadow_saved_filters WHERE organization_id=$1 AND (filters->'actor_id') ? $2)`, p.org, p.subject).Scan(&removed); err != nil || !removed {
		t.Fatal("real maintenance process retained its report/filter artifacts", removed, err)
	}
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-time.After(600 * time.Millisecond):
	}
	var after string
	if err := p.admin.QueryRow(ctx, `SELECT to_jsonb(j)::text FROM public.conversation_erasure_jobs j WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&after); err != nil || committed != after {
		t.Fatal("local worker changed a later artifact phase", err)
	}
}

func TestIdentityMaintenanceProcessRejectsServingAndProjectorCredentials(t *testing.T) {
	p := newIdentityMaintenanceScanFixture(t)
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
		err = RunIdentityMaintenance(ctx, Config{Role: RoleIdentityMaintenance, MigrationURL: dsn.String(), IdentityMaintenanceBatch: 1}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		cancel()
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Fatal("maintenance admitted restricted credentials or disclosed its DSN", principal, err)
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
	if err = RunIdentityMaintenance(ctx, Config{Role: RoleIdentityMaintenance, MigrationURL: dsn.String(), IdentityMaintenanceBatch: 1}, nil); err == nil {
		t.Fatal("maintenance admitted a read-only storage owner")
	}
}

func TestIdentityMaintenanceProcessWaitsForCommittedStorageBeforeClaimingJobs(t *testing.T) {
	p := newIdentityMaintenanceScanFixture(t)
	initializeFixtureIdentityAuxiliary(t, p)
	requireHTTP(t, p.as("owner", "DELETE", "/api/subjects/"+p.subject, nil), 202)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.identity_maintenance_scan RENAME TO synthetic_waiting_maintenance_scan`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `ALTER TABLE IF EXISTS public.synthetic_waiting_maintenance_scan RENAME TO identity_maintenance_scan`); err != nil {
			t.Error(err)
		}
	})
	done := make(chan error, 1)
	go func() {
		done <- RunIdentityMaintenance(ctx, Config{Role: RoleIdentityMaintenance, MigrationURL: p.admin.Config().ConnConfig.ConnString(), IdentityMaintenanceBatch: 1}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(6 * time.Second):
			t.Error("waiting process did not stop")
		}
	}()
	wait := func(query string) {
		t.Helper()
		for {
			var ready bool
			if err := p.admin.QueryRow(ctx, query, p.org, p.subject).Scan(&ready); err != nil {
				t.Fatal(err)
			}
			if ready {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatal("maintenance did not advance committed readiness")
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	wait(`SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name='milvago-identity-maintenance')
 AND EXISTS(SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2 AND revision=1 AND lease_until<=clock_timestamp())`)
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-time.After(250 * time.Millisecond):
	}
	var untouched bool
	if err := p.admin.QueryRow(ctx, `SELECT revision=1 AND phase='shadow' AND lease_until<=clock_timestamp() FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&untouched); err != nil || !untouched {
		t.Fatal("unready process claimed or changed its job", untouched, err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.synthetic_waiting_maintenance_scan RENAME TO identity_maintenance_scan`); err != nil {
		t.Fatal(err)
	}
	wait(`SELECT phase='other_artifacts' AND lease_until<=clock_timestamp() FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`)
}
