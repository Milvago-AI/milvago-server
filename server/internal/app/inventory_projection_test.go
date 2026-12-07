package app

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestInventoryProjectionRevokesInheritedWriteGrants(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	role := pgx.Identifier{f.a.config.RuntimeRole}.Sanitize()
	if _, err = tx.Exec(ctx, `GRANT ALL ON public.detector_candidate_observations,public.storage_backfills TO `+role+`; GRANT EXECUTE ON FUNCTION public.project_detector_candidates() TO `+role); err != nil {
		t.Fatal(err)
	}
	if err = initializeInventoryProjection(ctx, tx, role); err != nil {
		t.Fatal(err)
	}
	var writable, checkpoint, callable, readable bool
	if err = tx.QueryRow(ctx, `SELECT has_table_privilege($1,'public.detector_candidate_observations','INSERT,UPDATE,DELETE,TRUNCATE'),has_table_privilege($1,'public.storage_backfills','SELECT,INSERT,UPDATE,DELETE,TRUNCATE'),has_function_privilege($1,'public.project_detector_candidates()','EXECUTE'),has_table_privilege($1,'public.detector_candidate_observations','SELECT')`, f.a.config.RuntimeRole).Scan(&writable, &checkpoint, &callable, &readable); err != nil || writable || checkpoint || callable || !readable {
		t.Fatalf("grants not converged: write=%t checkpoint=%t function=%t read=%t err=%v", writable, checkpoint, callable, readable, err)
	}
}

func TestInventoryProjectionLifecycle(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	const device = "10000000-0000-0000-0000-000000000001"
	const report = "20000000-0000-0000-0000-000000000001"
	if _, err := f.admin.Exec(ctx, `INSERT INTO devices(organization_id,id,credential_hash,hostname,platform,version,status) VALUES($1,$2,decode(repeat('ab',32),'hex'),'Synthetic host','test','test','approved')`, f.org, device); err != nil {
		t.Fatal(err)
	}
	payload := `{"window_start":"2026-11-01T00:00:00Z","window_end":"2026-11-01T01:00:00Z","candidates":[{"domain":"fixture.example.invalid","count":2},{"domain":"fixture.example.invalid","count":3}]}`
	insert := `INSERT INTO detector_health(organization_id,device_id,id,payload) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`
	for range 2 {
		if _, err := f.admin.Exec(ctx, insert, f.org, device, report, payload); err != nil {
			t.Fatal(err)
		}
	}
	check := func(rows, observations int) {
		t.Helper()
		tx, err := tenantTx(ctx, f.a.db, f.org)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		var n, total int
		if err = tx.QueryRow(ctx, `SELECT count(*),coalesce(sum(observations),0) FROM detector_candidate_observations`).Scan(&n, &total); err != nil {
			t.Fatal(err)
		}
		if n != rows || total != observations {
			t.Fatalf("projection = %d/%d, want %d/%d", n, total, rows, observations)
		}
	}
	check(1, 5)
	other, err := tenantTx(ctx, f.a.db, "30000000-0000-0000-0000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err = other.QueryRow(ctx, `SELECT count(*) FROM detector_candidate_observations`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	other.Rollback(ctx)
	if n != 0 {
		t.Fatal("projection leaked another tenant")
	}
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	var writable, executable bool
	err = tx.QueryRow(ctx, `SELECT has_table_privilege(current_user,'public.detector_candidate_observations','INSERT') OR has_table_privilege(current_user,'public.detector_candidate_observations','UPDATE') OR has_table_privilege(current_user,'public.detector_candidate_observations','DELETE'),has_function_privilege(current_user,'public.project_detector_candidates()','EXECUTE')`).Scan(&writable, &executable)
	tx.Rollback(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if writable || executable {
		t.Fatal("runtime can tamper with projection")
	}
	migration, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = migration.Exec(ctx, `DELETE FROM detector_candidate_observations; UPDATE storage_backfills SET completed=false,organization_id='00000000-0000-0000-0000-000000000000',device_id='00000000-0000-0000-0000-000000000000',report_id='00000000-0000-0000-0000-000000000000'`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = initializeInventoryProjection(ctx, migration, `"milvago_runtime"`); err != nil {
			t.Fatal(err)
		}
	}
	if err = migration.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = resumeStorageBackfills(ctx, f.admin); err != nil {
		t.Fatal(err)
	}
	check(1, 5)
	mutation, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = mutation.Exec(ctx, `UPDATE detector_health SET payload=jsonb_set(payload,'{candidates}','[]') WHERE organization_id=$1 AND device_id=$2 AND id=$3`, f.org, device, report); err != nil {
		t.Fatal(err)
	}
	mutation.Rollback(ctx)
	check(1, 5)
	if _, err = f.admin.Exec(ctx, `UPDATE detector_health SET payload=jsonb_set(payload,'{candidates}','[]') WHERE organization_id=$1 AND device_id=$2 AND id=$3`, f.org, device, report); err != nil {
		t.Fatal(err)
	}
	check(0, 0)
	if _, err = f.admin.Exec(ctx, `UPDATE detector_health SET payload=$4 WHERE organization_id=$1 AND device_id=$2 AND id=$3`, f.org, device, report, payload); err != nil {
		t.Fatal(err)
	}
	check(1, 5)
	if _, err = f.admin.Exec(ctx, `DELETE FROM detector_health WHERE organization_id=$1 AND device_id=$2 AND id=$3`, f.org, device, report); err != nil {
		t.Fatal(err)
	}
	check(0, 0)
}

func TestInventoryProjectionRejectsIncompatibleCover(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `DROP INDEX shadow_events_presence_cover; CREATE INDEX shadow_events_presence_cover ON shadow_events(organization_id)`); err != nil {
		t.Fatal(err)
	}
	if err = initializeInventoryProjection(ctx, tx, `"milvago_runtime"`); err == nil {
		t.Fatal("incompatible covering index accepted")
	}
}
