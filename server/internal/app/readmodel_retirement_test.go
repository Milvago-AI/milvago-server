package app

import (
	"context"
	"testing"
	"time"
)

func TestPresenceReadmodelPhysicalRetirementIsAtomicAndSkipsCheckpointOwner(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -maxDataRetentionDays-1)
	day := old.Truncate(24 * time.Hour)
	prepareFixtureFactDay(t, p.admin, old)
	seedPresenceReadmodel(t, p, old, 1, "synthetic-retired.example.invalid", "observed", "presence")
	var queued int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_work WHERE organization_id=$1 AND bucket_start<$2`, p.org, day.Add(24*time.Hour)).Scan(&queued); err != nil || queued != 0 {
		t.Fatal("a fully expired source recreated projection work", queued, err)
	}
	for _, query := range []string{
		`INSERT INTO readmodel_presence_buckets VALUES($1,$2,$3,30,now(),'infinity',1)`,
		`INSERT INTO readmodel_presence_hours VALUES($1,$2,$3,'synthetic-retired.example.invalid',1,0,$3,$3)`,
		`INSERT INTO readmodel_work(organization_id,device_id,device_scoped,family,bucket_start) VALUES($1,$2,true,'shadow',$3)`,
	} {
		if _, err := p.admin.Exec(ctx, query, p.org, p.device, old.Truncate(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	for _, query := range []string{
		`INSERT INTO readmodel_presence_day_buckets VALUES($1,$2,$3,30,now(),'infinity',1)`,
		`INSERT INTO readmodel_presence_days VALUES($1,$2,$3,'synthetic-retired.example.invalid',1,0,$3,$3)`,
	} {
		if _, err := p.admin.Exec(ctx, query, p.org, p.device, day); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO readmodel_backfills(organization_id,model,day,completed) VALUES($1,'presence_v2',$2,true)`, p.org, day); err != nil {
		t.Fatal(err)
	}
	holder, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback(ctx)
	if _, err = holder.Exec(ctx, `SELECT 1 FROM readmodel_backfills WHERE organization_id=$1 AND model='presence_v2' AND day=$2 FOR UPDATE`, p.org, day); err != nil {
		t.Fatal(err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "shadow_events", day, now.AddDate(0, 0, -maxDataRetentionDays)); err != nil || done {
		t.Fatal("retirement waited for or stole an active backfill checkpoint", done, err)
	}
	_ = holder.Rollback(ctx)
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.fail_derived_retirement_audit() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN
 IF NEW.action IN ('retention.purge','retention.partition.drop') THEN RAISE EXCEPTION 'synthetic derived audit failure'; END IF; RETURN NEW; END $f$;
 CREATE TRIGGER fail_derived_retirement_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.fail_derived_retirement_audit()`); err != nil {
		t.Fatal(err)
	}
	if _, err := retireFactGroupDay(ctx, p.admin, "shadow_events", day, now.AddDate(0, 0, -maxDataRetentionDays)); err == nil {
		t.Fatal("derived retirement committed without audit")
	}
	var headers, work, source int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM readmodel_presence_buckets WHERE organization_id=$1)+(SELECT count(*) FROM readmodel_presence_day_buckets WHERE organization_id=$1),
 (SELECT count(*) FROM readmodel_work WHERE organization_id=$1 AND family='shadow'),(SELECT count(*) FROM shadow_events WHERE organization_id=$1 AND id='d6000000-0000-4000-8000-000000000001')`, p.org).Scan(&headers, &work, &source); err != nil || headers != 2 || work != 1 || source != 1 {
		t.Fatal("failed audit changed only part of derived/source state", headers, work, source, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER fail_derived_retirement_audit ON public.audit; DROP FUNCTION public.fail_derived_retirement_audit()`); err != nil {
		t.Fatal(err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "shadow_events", day, now.AddDate(0, 0, -maxDataRetentionDays)); err != nil || !done {
		t.Fatal("derived retirement did not resume", done, err)
	}
	var hours, checkpoints, receipts int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM readmodel_presence_buckets WHERE organization_id=$1)+(SELECT count(*) FROM readmodel_presence_day_buckets WHERE organization_id=$1),
 (SELECT count(*) FROM readmodel_work WHERE organization_id=$1 AND family='shadow'),(SELECT count(*) FROM shadow_events WHERE organization_id=$1 AND id='d6000000-0000-4000-8000-000000000001'),
 (SELECT count(*) FROM readmodel_presence_hours WHERE organization_id=$1)+(SELECT count(*) FROM readmodel_presence_days WHERE organization_id=$1),(SELECT count(*) FROM readmodel_backfills WHERE organization_id=$1),
 (SELECT count(*) FROM event_registry WHERE organization_id=$1 AND event_id='d6000000-0000-4000-8000-000000000001')`, p.org).Scan(&headers, &work, &source, &hours, &checkpoints, &receipts); err != nil || headers != 0 || work != 0 || source != 0 || hours != 0 || checkpoints != 0 || receipts != 1 {
		t.Fatal("retired partition left derived rows or lost replay protection", headers, work, source, hours, checkpoints, receipts, err)
	}
}

func TestPresenceReadmodelPhysicalRetirementUsesBoundedCommits(t *testing.T) {
	p, _ := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -maxDataRetentionDays-1)
	day := old.Truncate(24 * time.Hour)
	prepareFixtureFactDay(t, p.admin, old)
	if _, err := p.admin.Exec(ctx, `INSERT INTO readmodel_work(organization_id,device_id,device_scoped,family,bucket_start)
 SELECT $1,lpad(n::text,32,'0')::uuid,true,'shadow',$2 FROM generate_series(1,5001)n`, p.org, day); err != nil {
		t.Fatal(err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "shadow_events", day, now.AddDate(0, 0, -maxDataRetentionDays)); err != nil || done {
		t.Fatal("derived drain exceeded its committed bound", done, err)
	}
	var remaining int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_work WHERE organization_id=$1 AND family='shadow'`, p.org).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatal("derived drain lost its bounded checkpoint", remaining, err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "shadow_events", day, now.AddDate(0, 0, -maxDataRetentionDays)); err != nil || !done {
		t.Fatal("derived drain did not finish after restart", done, err)
	}
	var audited int
	if err := p.admin.QueryRow(ctx, `SELECT coalesce(sum((details->>'readmodel_work')::int),0) FROM audit WHERE organization_id=$1 AND action='retention.purge'`, p.org).Scan(&audited); err != nil || audited != 5001 {
		t.Fatal("derived drain audit differs from roots removed", audited, err)
	}
}
