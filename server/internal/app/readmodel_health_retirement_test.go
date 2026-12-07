package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestHealthProjectionRetirementBoundsReportsPreservesCurrentAndRechecksCursor(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	now := time.Now().UTC()
	day := now.Truncate(24*time.Hour).AddDate(0, 0, -1097)
	for _, table := range []string{"detector_health", "detector_candidate_observations"} {
		if err := prepareFactStorageDay(ctx, p.admin, table, day); err != nil {
			t.Fatal(err)
		}
	}
	at := day.Add(time.Minute)
	const oldReport = "00000000-0000-0000-0000-000000000001"
	seedHealthProjectionReport(t, p, p.device, oldReport, at, `[{"domain":"synthetic.example.invalid","count":5}]`)
	if pass, err := enqueueHealthProjectionBackfill(ctx, pool, p.org, day, 1); err != nil || pass.Reports != 1 {
		t.Fatal(pass, err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.health_projection_work(organization_id,device_id,report_id,received_at,bucket_start,queued_at)
 SELECT $1,$2,lpad(n::text,32,'0')::uuid,$3,date_trunc('hour',$3::timestamptz,'UTC'),clock_timestamp()
 FROM generate_series(2,5001)n`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	seedHealthProjectionReport(t, p, p.device, "f0000000-0000-0000-0000-000000000001", now, `[{"domain":"synthetic.example.invalid","count":7}]`)
	assertHealthProjectionState(t, p, 5002, 2, 2, 12)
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
	if _, err = tx.Exec(ctx, `SELECT day FROM public.health_projection_backfills WHERE organization_id=$1 AND day=$2 FOR UPDATE`, p.org, day); err != nil {
		t.Fatal(err)
	}
	cutoff := now.AddDate(0, 0, -1095)
	if done, err := retireFactGroupDay(ctx, p.admin, "detector_health", day, cutoff); err != nil || done {
		t.Fatal("retirement bypassed active health cursor", done, err)
	}
	assertHealthProjectionState(t, p, 5002, 2, 2, 12)
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `CREATE FUNCTION public.fail_health_retirement_audit() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN
 IF NEW.action='retention.purge' THEN RAISE EXCEPTION 'synthetic health retirement audit failure'; END IF; RETURN NEW; END $f$;
 CREATE TRIGGER fail_health_retirement_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.fail_health_retirement_audit()`); err != nil {
		t.Fatal(err)
	}
	if _, err = retireFactGroupDay(ctx, p.admin, "detector_health", day, cutoff); err == nil {
		t.Fatal("health cleanup committed without its audit")
	}
	assertHealthProjectionState(t, p, 5002, 2, 2, 12)
	if _, err = p.admin.Exec(ctx, `DROP TRIGGER fail_health_retirement_audit ON public.audit; DROP FUNCTION public.fail_health_retirement_audit()`); err != nil {
		t.Fatal(err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "detector_health", day, cutoff); err != nil || done {
		t.Fatal("health cleanup exceeded its first bounded commit", done, err)
	}
	assertHealthProjectionState(t, p, 3, 2, 2, 12)
	if done, err := retireFactGroupDay(ctx, p.admin, "detector_health", day, cutoff); err != nil || done {
		t.Fatal("health cleanup skipped its marker commit", done, err)
	}
	assertHealthProjectionState(t, p, 1, 1, 2, 12)
	if done, err := retireFactGroupDay(ctx, p.admin, "detector_health", day, cutoff); err != nil || done {
		t.Fatal("health cursor cleanup shared its transaction with native DDL", done, err)
	}
	// A cursor can arrive after preparation commits. The exclusive native
	// transition must recheck it even when no hour/report marker remains.
	if _, err = p.admin.Exec(ctx, `INSERT INTO public.health_projection_backfills(organization_id,day,device_id,report_id,received_at,cursor_set,complete,updated_at)
 VALUES($1,$2,$3,$4,'1970-01-01Z',false,true,clock_timestamp())`, p.org, day, p.device, oldReport); err != nil {
		t.Fatal(err)
	}
	if done, err := finalizeFactGroupRetirement(ctx, p.admin, "detector_health", day, day.AddDate(0, 0, 1), []string{"detector_candidate_observations", "detector_health"}); err != nil || done {
		t.Fatal("native fence ignored a late health cursor", done, err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "detector_health", day, cutoff); err != nil || done {
		t.Fatal("late cursor did not get its own commit", done, err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "detector_health", day, cutoff); err != nil || !done {
		t.Fatal("drained health partition did not retire", done, err)
	}
	assertHealthProjectionState(t, p, 1, 1, 1, 7)
	var oldFacts, oldReceipts, cursors, audited int
	if err = p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.detector_health WHERE organization_id=$1 AND id=$2),
 (SELECT count(*) FROM public.ingest_registry WHERE family='health' AND organization_id=$1 AND fact_id=$2),
 (SELECT count(*) FROM public.health_projection_backfills WHERE organization_id=$1 AND day=$3),
 (SELECT coalesce(sum((details->>'health_report_work')::integer),0) FROM public.audit WHERE organization_id=$1 AND action='retention.purge')`, p.org, oldReport, day).Scan(&oldFacts, &oldReceipts, &cursors, &audited); err != nil || oldFacts != 0 || oldReceipts != 1 || cursors != 0 || audited != 5001 {
		t.Fatal("health retirement lost custody, receipt or audit", oldFacts, oldReceipts, cursors, audited, err)
	}
}

func TestHealthProjectionCannotBypassShadowOnlyProductionActivation(t *testing.T) {
	p, _ := newHealthProjectionFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = publishProductionReadmodelProtocolTx(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("standalone health installation bypassed shadow-only activation")
	}
}
