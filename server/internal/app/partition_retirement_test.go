package app

import (
	"context"
	"testing"
	"time"
)

func TestPartitionRetirementGroupsKeepAuditAndForeignKeysAtomic(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -1096)
	day := time.Date(old.Year(), old.Month(), old.Day(), 0, 0, 0, 0, time.UTC)
	for _, table := range []string{"shadow_events", "shadow_content", "detector_health", "detector_candidate_observations"} {
		if err := prepareFactStorageDay(ctx, p.admin, table, day); err != nil {
			t.Fatal(err)
		}
	}
	event := "80000000-0000-4000-8000-000000000001"
	report := "80000000-0000-4000-8000-000000000002"
	if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity) VALUES($1,$2,$3,$4,'navigation','chatgpt.com','chrome','browser','observed',1,0,'normal')`, p.org, p.device, event, old); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_content(event_occurred_at,organization_id,device_id,event_id,encrypted,expires_at) VALUES($4,$1,$2,$3,'\x0102',now()-interval '1 day')`, p.org, p.device, event, old); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO detector_health(organization_id,device_id,id,payload,received_at) VALUES($1,$2,$3,'{"candidates":[{"domain":"synthetic-retirement.invalid","count":3}]}',$4)`, p.org, p.device, report, old); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.fail_group_partition_audit() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN
 IF NEW.action='retention.partition.drop' THEN RAISE EXCEPTION 'synthetic group audit failure'; END IF; RETURN NEW; END $f$;
CREATE TRIGGER fail_group_partition_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.fail_group_partition_audit()`); err != nil {
		t.Fatal(err)
	}
	if _, err := retireFactGroupDay(ctx, p.admin, "detector_health", day, now.AddDate(0, 0, -1095)); err == nil {
		t.Fatal("health partition removal ignored failed audit")
	}
	var health, projection int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM detector_health WHERE id=$1),(SELECT count(*) FROM detector_candidate_observations WHERE report_id=$1)`, report).Scan(&health, &projection); err != nil || health != 1 || projection != 1 {
		t.Fatal("failed audit removed only part of the health group", health, projection, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER fail_group_partition_audit ON public.audit; DROP FUNCTION public.fail_group_partition_audit()`); err != nil {
		t.Fatal(err)
	}
	if done, err := retireFactGroupDay(ctx, p.a.db, "detector_health", day, now.AddDate(0, 0, -1095)); err == nil || done {
		t.Fatal("runtime acquired physical partition retirement", done, err)
	}
	if err := retireExpiredFactGroups(ctx, p.admin); err != nil {
		t.Fatal(err)
	}
	var facts, contents, healthRows, candidates, audits, receipts int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM shadow_events WHERE id=$1),(SELECT count(*) FROM shadow_content WHERE event_id=$1),(SELECT count(*) FROM detector_health WHERE id=$2),(SELECT count(*) FROM detector_candidate_observations WHERE report_id=$2),(SELECT count(*) FROM audit WHERE action='retention.partition.drop' AND (details->>'partitions')::int=2),(SELECT count(*) FROM event_registry WHERE event_id=$1)`, event, report).Scan(&facts, &contents, &healthRows, &candidates, &audits, &receipts); err != nil || facts != 0 || contents != 0 || healthRows != 0 || candidates != 0 || audits != 2 || receipts != 1 {
		t.Fatal("physical retirement orphaned data, receipts or audit", facts, contents, healthRows, candidates, audits, receipts, err)
	}
	if err := retireExpiredFactGroups(ctx, p.admin); err != nil {
		t.Fatal("retirement restart was not idempotent", err)
	}
	if _, err := retireFactGroupDay(ctx, p.admin, "detector_health", day.AddDate(0, 0, 2), now.AddDate(0, 0, -1095)); err == nil {
		t.Fatal("partly retained date was retired")
	}
	if _, err := retireFactGroupDay(ctx, p.admin, "users", day, now); err == nil {
		t.Fatal("retirement accepted an arbitrary relation")
	}
	if _, err := retireFactGroupDay(ctx, p.admin, "shadow_events", time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC), now.AddDate(0, 0, 10)); err == nil {
		t.Fatal("caller-supplied cutoff bypassed the database admission horizon")
	}
}

func TestPartitionRetirementDrainsDecisionReferencesInBoundedBatches(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -1096)
	day := time.Date(old.Year(), old.Month(), old.Day(), 0, 0, 0, 0, time.UTC)
	prepareFixtureFactDay(t, p.admin, old)
	event := "80000000-0000-4000-8000-000000000003"
	if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity) VALUES($1,$2,$3,$4,'navigation','chatgpt.com','chrome','browser','observed',1,0,'normal')`, p.org, p.device, event, old); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy) SELECT $1,md5('synthetic-retirement/'||n)||md5('synthetic-retirement/'||n),'{}' FROM generate_series(1,5001)n`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_decisions(organization_id,id,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 SELECT $1,gen_random_uuid(),'browser',md5('synthetic-retirement/'||n)||md5('synthetic-retirement/'||n),$2,$3,'observe','unknown','[]',now()+interval '1 day' FROM generate_series(1,5001)n`, p.org, p.device, event); err != nil {
		t.Fatal(err)
	}
	cutoff := now.AddDate(0, 0, -1095)
	if done, err := retireFactGroupDay(ctx, p.admin, "shadow_events", day, cutoff); err != nil || done {
		t.Fatal("decision drain was unbounded or retired a referenced partition", done, err)
	}
	var remaining, facts int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM dlp_decisions WHERE event_id=$1),(SELECT count(*) FROM shadow_events WHERE id=$1)`, event).Scan(&remaining, &facts); err != nil || remaining != 1 || facts != 1 {
		t.Fatal("bounded decision drain lost its checkpoint", remaining, facts, err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "shadow_events", day, cutoff); err != nil || !done {
		t.Fatal("decision drain did not finish on restart", done, err)
	}
	var audited int
	if err := p.admin.QueryRow(ctx, `SELECT coalesce(sum((details->>'dlp_event_links')::int),0) FROM audit WHERE action='retention.purge'`).Scan(&audited); err != nil || audited != 5001 {
		t.Fatal("decision drain audit does not match deletions", audited, err)
	}
}
