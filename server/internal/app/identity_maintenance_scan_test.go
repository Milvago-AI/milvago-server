package app

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newIdentityMaintenanceScanFixture(t *testing.T) *projectionFixture {
	t.Helper()
	p, _, _ := newIdentityBindingIngestFixture(t)
	initializeFixtureIdentityErasureAPI(t, p)
	initializeFixtureIdentityReadFloors(t, p)
	initializeFixtureIdentityBindingBootstrap(t, p)
	ctx := context.Background()
	if pass, err := bootstrapIdentityBindingBatch(ctx, p.admin, p.org, 500); err != nil || !pass.Complete {
		t.Fatal("maintenance fixture did not complete empty binding bootstrap", pass, err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for range 2 {
		if err = initializeIdentityMaintenanceScan(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TABLE public.identity_maintenance_scan`); err != nil {
			t.Error(err)
		}
	})
	return p
}

func seedIdentityMaintenanceScanJobs(t *testing.T, p *projectionFixture, maximum int) {
	t.Helper()
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.conversation_erasure_jobs
 (organization_id,subject_id,job_id,phase,lease_id,lease_until,revision,fact_count,reference_count,pass_count,created_at,updated_at)
 SELECT $1,lpad(n::text,32,'0')::uuid,gen_random_uuid(),
 CASE WHEN n BETWEEN 128 AND 255 THEN 'awaiting_authority' ELSE 'shadow' END,
 '00000000-0000-0000-0000-000000000000',CASE WHEN n<128 THEN clock_timestamp()+interval '1 hour' ELSE '1970-01-01 UTC'::timestamptz END,
 1,0,0,0,clock_timestamp(),clock_timestamp() FROM generate_series(0,$2::integer)n`, p.org, maximum); err != nil {
		t.Fatal(err)
	}
}

func TestIdentityMaintenanceScanAuxiliarySkipsFinishedJobsAndRejectsPartialMigration(t *testing.T) {
	p := newIdentityMaintenanceScanFixture(t)
	ctx := context.Background()
	initializeFixtureIdentityAuxiliary(t, p)
	seedIdentityMaintenanceScanJobs(t, p, 2)
	if _, err := p.admin.Exec(ctx, `UPDATE public.conversation_erasure_jobs SET phase=CASE WHEN subject_id='00000000-0000-0000-0000-000000000001' THEN 'awaiting_authority' ELSE 'other_artifacts' END,
 lease_until='1970-01-01 UTC' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	finish := func(subject string) {
		t.Helper()
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.identity_erasure_auxiliary_progress
 SELECT organization_id,subject_id,job_id,'00000000-0000-0000-0000-000000000000',false,true,true,clock_timestamp()
 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, subject); err != nil {
			t.Fatal(err)
		}
	}
	finish("00000000-0000-0000-0000-000000000000")
	pass, err := scanIdentityErasureJobs(ctx, p.admin, p.org, 128)
	if err != nil || pass.Subject != "00000000-0000-0000-0000-000000000002" || pass.Phase != "other_artifacts" || pass.Examined != 3 || pass.Waiting {
		t.Fatal("auxiliary scanner skipped eligible work or selected finished authority", pass, err)
	}
	finish(pass.Subject)
	if pass, err = scanIdentityErasureJobs(ctx, p.admin, p.org, 128); err != nil || !pass.Wrapped {
		t.Fatal("auxiliary scanner did not retain its final empty seek", pass, err)
	}
	if pass, err = scanIdentityErasureJobs(ctx, p.admin, p.org, 128); err != nil || pass.Subject != "" || pass.Examined != 3 {
		t.Fatal("auxiliary scanner reselected a committed completed auxiliary batch", pass, err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER FUNCTION public.fence_erasing_saved_filter_subject() RENAME TO synthetic_missing_auxiliary_fence`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `ALTER FUNCTION public.synthetic_missing_auxiliary_fence() RENAME TO fence_erasing_saved_filter_subject`); err != nil {
			t.Error(err)
		}
	})
	if pass, err = scanIdentityErasureJobs(ctx, p.admin, p.org, 128); err == nil || pass != (identityMaintenanceScanPass{}) {
		t.Fatal("auxiliary scanner advanced while its migration was partial", pass, err)
	}
}

func TestIdentityMaintenanceScanBoundsIneligiblePrefixAndPreservesZeroCursor(t *testing.T) {
	p := newIdentityMaintenanceScanFixture(t)
	ctx := context.Background()
	seedIdentityMaintenanceScanJobs(t, p, 258)
	for n := range 2 {
		pass, err := scanIdentityErasureJobs(ctx, p.admin, p.org, 128)
		if err != nil || pass.Examined != 128 || pass.Subject != "" || pass.Wrapped || pass.Waiting {
			t.Fatal("bounded scan failed to advance its ineligible prefix", n, pass, err)
		}
	}
	for n := range 3 {
		pass, err := scanIdentityErasureJobs(ctx, p.admin, p.org, 128)
		expected := fmt.Sprintf("00000000-0000-0000-0000-%012d", 256+n)
		if err != nil || pass.Examined != 3-n || pass.Subject != expected || pass.Wrapped || pass.Waiting {
			t.Fatal("scan skipped an unchosen key from its previous page", n, pass, err)
		}
	}
	if pass, err := scanIdentityErasureJobs(ctx, p.admin, p.org, 128); err != nil || !pass.Wrapped || pass.Examined != 0 || pass.Subject != "" {
		t.Fatal("scan failed its empty seek wrap", pass, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.conversation_erasure_jobs SET lease_until='1970-01-01 UTC' WHERE organization_id=$1 AND subject_id='00000000-0000-0000-0000-000000000000'`, p.org); err != nil {
		t.Fatal(err)
	}
	pass, err := scanIdentityErasureJobs(ctx, p.admin, p.org, 128)
	if err != nil || pass.Subject != "00000000-0000-0000-0000-000000000000" || pass.Wrapped || pass.Waiting {
		t.Fatal("real zero subject was skipped", pass, err)
	}
	var valid bool
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT cursor_set AND subject_id='00000000-0000-0000-0000-000000000000' FROM public.identity_maintenance_scan WHERE organization_id=$1)
 AND (SELECT bool_and(revision=1 AND lease_id='00000000-0000-0000-0000-000000000000') FROM public.conversation_erasure_jobs WHERE organization_id=$1)`, p.org).Scan(&valid); err != nil || !valid {
		t.Fatal("scan claimed a job or confused a zero cursor with an empty scan", valid, err)
	}
}

func TestIdentityMaintenanceScanBusyCursorFailureRollbackAndRestrictedAuthority(t *testing.T) {
	p := newIdentityMaintenanceScanFixture(t)
	ctx := context.Background()
	seedIdentityMaintenanceScanJobs(t, p, 257)
	if _, err := scanIdentityErasureJobs(ctx, p.admin, p.org, 128); err != nil {
		t.Fatal(err)
	}
	capture := func() string {
		t.Helper()
		var state string
		if err := p.admin.QueryRow(ctx, `SELECT to_jsonb(c)::text FROM public.identity_maintenance_scan c WHERE organization_id=$1`, p.org).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	before := capture()
	conn, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	holder, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	var held string
	if err = holder.QueryRow(ctx, `SELECT subject_id::text FROM public.identity_maintenance_scan WHERE organization_id=$1 FOR UPDATE`, p.org).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if pass, err := scanIdentityErasureJobs(ctx, p.admin, p.org, 128); err != nil || !pass.Waiting || pass.Examined != 0 || pass.Subject != "" {
		t.Fatal("busy cursor was advanced", pass, err)
	}
	rollbackReadmodelWork(holder)
	if capture() != before {
		t.Fatal("busy scan changed durable cursor")
	}
	if _, err = p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_fail_identity_scan() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'synthetic scan rollback'; END $f$;
 REVOKE ALL ON FUNCTION public.synthetic_fail_identity_scan() FROM PUBLIC;
 CREATE TRIGGER synthetic_scan_failure BEFORE UPDATE ON public.identity_maintenance_scan FOR EACH ROW EXECUTE FUNCTION public.synthetic_fail_identity_scan()`); err != nil {
		t.Fatal(err)
	}
	if pass, err := scanIdentityErasureJobs(ctx, p.admin, p.org, 128); err == nil || pass.Examined != 0 || pass.Subject != "" {
		t.Fatal("late cursor failure exposed provisional progress", pass, err)
	}
	if capture() != before {
		t.Fatal("late failure committed scan progress")
	}
	if _, err = p.admin.Exec(ctx, `DROP TRIGGER synthetic_scan_failure ON public.identity_maintenance_scan; DROP FUNCTION public.synthetic_fail_identity_scan()`); err != nil {
		t.Fatal(err)
	}
	for _, principal := range []string{"milvago_runtime", "milvago_projector"} {
		cfg := p.admin.Config().Copy()
		cfg.MaxConns, cfg.MinConns = 1, 0
		cfg.ConnConfig.User = principal
		cfg.ConnConfig.Password = "fixture-runtime"
		if principal == "milvago_projector" {
			cfg.ConnConfig.Password = "fixture-projector"
		}
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		pass, err := scanIdentityErasureJobs(ctx, pool, p.org, 128)
		pool.Close()
		if err == nil || pass.Examined != 0 || pass.Subject != "" {
			t.Fatal("restricted role advanced private scan", principal, pass, err)
		}
	}
	if capture() != before {
		t.Fatal("restricted role changed durable cursor")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if pass, err := scanIdentityErasureJobs(canceled, p.admin, p.org, 128); !errors.Is(err, context.Canceled) || pass.Examined != 0 || pass.Subject != "" {
		t.Fatal("canceled scan advanced", pass, err)
	}
}

func TestIdentityMaintenanceScanRefusesIncompleteBootstrapAndUnknownGrant(t *testing.T) {
	p := newIdentityMaintenanceScanFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.identity_binding_bootstrap SET complete=false WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := scanIdentityErasureJobs(ctx, p.admin, p.org, 128); err != nil || !pass.Waiting || pass.Examined != 0 {
		t.Fatal("scan bypassed incomplete bootstrap", pass, err)
	}
	var rows int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.identity_maintenance_scan WHERE organization_id=$1`, p.org).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("unready scan initialized progress", rows, err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `GRANT SELECT ON public.identity_maintenance_scan TO milvago_lookup`); err != nil {
		t.Fatal(err)
	}
	if err = initializeIdentityMaintenanceScan(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("scan initializer accepted unknown authority")
	}
}

func TestIdentityMaintenanceScanValidatesBeforeConnecting(t *testing.T) {
	for _, maximum := range []int{-1, 0, 129, 1000000} {
		if _, err := scanIdentityErasureJobs(context.Background(), nil, "00000000-0000-0000-0000-000000000000", maximum); err == nil {
			t.Fatal("invalid bound reached connection", maximum)
		}
	}
	for _, org := range []string{"", "image/png", "{}", "00000000-0000-0000-0000-000000000000'"} {
		if _, err := scanIdentityErasureJobs(context.Background(), nil, org, 1); err == nil {
			t.Fatal("invalid scope reached connection", org)
		}
	}
}

func TestIdentityMaintenanceScanConcurrentScannersAndOrganizationsKeepSeparateProgress(t *testing.T) {
	p := newIdentityMaintenanceScanFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	seedIdentityMaintenanceScanJobs(t, p, 1)
	if _, err := p.admin.Exec(ctx, `UPDATE public.conversation_erasure_jobs SET lease_until='1970-01-01 UTC' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	cfg := p.admin.Config().Copy()
	cfg.MaxConns, cfg.MinConns = 2, 0
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	type result struct {
		pass identityMaintenanceScanPass
		err  error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	for range 2 {
		go func() {
			<-start
			pass, err := scanIdentityErasureJobs(ctx, pool, p.org, 128)
			results <- result{pass, err}
		}()
	}
	close(start)
	seen := map[string]bool{}
	for range 2 {
		select {
		case r := <-results:
			if r.err != nil || r.pass.Subject == "" || r.pass.Waiting || seen[r.pass.Subject] {
				t.Fatal("concurrent scan reused or lost cursor progress", r.pass, r.err)
			}
			seen[r.pass.Subject] = true
		case <-ctx.Done():
			t.Fatal("concurrent scans did not finish", ctx.Err())
		}
	}
	if !seen["00000000-0000-0000-0000-000000000000"] || !seen["00000000-0000-0000-0000-000000000001"] {
		t.Fatal("concurrent scans skipped real zero or successor")
	}
	var other string
	if err = p.admin.QueryRow(ctx, `INSERT INTO public.organizations(name,parent_id) VALUES('Synthetic maintenance scope',$1) RETURNING id`, p.org).Scan(&other); err != nil {
		t.Fatal(err)
	}
	seed, err := tenantTx(ctx, p.admin, other)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(seed)
	if _, err = seed.Exec(ctx, `INSERT INTO public.settings(organization_id) VALUES($1) ON CONFLICT DO NOTHING`, other); err != nil {
		t.Fatal(err)
	}
	if _, err = seed.Exec(ctx, `INSERT INTO public.conversation_erasure_jobs
 (organization_id,subject_id,job_id,phase,lease_id,lease_until,revision,fact_count,reference_count,pass_count,created_at,updated_at)
 VALUES($1,'00000000-0000-0000-0000-000000000000',gen_random_uuid(),'shadow','00000000-0000-0000-0000-000000000000','1970-01-01 UTC',1,0,0,0,clock_timestamp(),clock_timestamp())`, other); err != nil {
		t.Fatal(err)
	}
	if err = seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var before, after string
	if err = p.admin.QueryRow(ctx, `SELECT to_jsonb(c)::text FROM public.identity_maintenance_scan c WHERE organization_id=$1`, p.org).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if pass, err := scanIdentityErasureJobs(ctx, pool, other, 128); err != nil || pass.Subject != "00000000-0000-0000-0000-000000000000" || pass.Waiting {
		t.Fatal("independent organization did not select its own job", pass, err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT to_jsonb(c)::text FROM public.identity_maintenance_scan c WHERE organization_id=$1`, p.org).Scan(&after); err != nil || before != after {
		t.Fatal("another organization moved root scheduling state", err)
	}
}
