package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestBoundedAuxiliaryPurgeAtomicResumeAndLocks(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	for _, family := range auxiliaryPurgeFamilies {
		if _, err := f.a.purgeAuxiliaryBatch(ctx, f.org, family); err != nil {
			t.Fatalf("%s empty purge: %v", family, err)
		}
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO subject_views(organization_id,actor_id,subject,view,last_at)
 SELECT $1::uuid,$2::uuid,'synthetic-expired-'||n,'synthetic',now()-interval '1 hour' FROM generate_series(1,5001)n
 UNION ALL SELECT $1::uuid,$2::uuid,'synthetic-live','synthetic',now()`, f.org, f.user); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `ALTER TABLE audit ADD CONSTRAINT synthetic_auxiliary_audit_failure CHECK(action<>'retention.purge') NOT VALID`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.a.purgeAuxiliaryBatch(ctx, f.org, "consultation_dedupe"); err == nil {
		t.Fatal("auxiliary deletion committed without audit")
	}
	var remaining int
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM subject_views`).Scan(&remaining); err != nil || remaining != 5002 {
		t.Fatal("audit failure did not roll back auxiliary deletion", remaining, err)
	}
	if _, err := f.admin.Exec(ctx, `ALTER TABLE audit DROP CONSTRAINT synthetic_auxiliary_audit_failure`); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int64{5000, 1, 0} {
		if count, err := f.a.purgeAuxiliaryBatch(ctx, f.org, "consultation_dedupe"); err != nil || count != want {
			t.Fatal("auxiliary purge did not resume at its root bound", count, want, err)
		}
	}
	var counted int
	if err := f.admin.QueryRow(ctx, `SELECT coalesce(sum((details->>'consultation_dedupe')::int),0) FROM audit WHERE action='retention.purge'`).Scan(&counted); err != nil || counted != 5001 {
		t.Fatal("auxiliary audit lost root counts", counted, err)
	}
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM subject_views WHERE subject='synthetic-live'`).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatal("unexpired consultation was deleted", err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO subject_views(organization_id,actor_id,subject,view,last_at) VALUES($1,$2,'synthetic-locked','synthetic',now()-interval '1 hour')`, f.org, f.user); err != nil {
		t.Fatal(err)
	}
	locked, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer locked.Rollback(ctx)
	if _, err = locked.Exec(ctx, `SELECT 1 FROM subject_views WHERE subject='synthetic-locked' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if count, err := f.a.purgeAuxiliaryBatch(short, f.org, "consultation_dedupe"); err != nil || count != 0 {
		t.Fatal("locked auxiliary row blocked the batch", count, err)
	}
	locked.Rollback(ctx)
	if count, err := f.a.purgeAuxiliaryBatch(ctx, f.org, "consultation_dedupe"); err != nil || count != 1 {
		t.Fatal("unlocked auxiliary row did not resume", count, err)
	}
	for _, family := range []string{"", "audit", "subject_views;DROP TABLE devices", "public.subject_views"} {
		if _, err := boundedAuxiliaryPurgeSQL(family); err == nil {
			t.Fatal("arbitrary purge relation accepted", family)
		}
	}
	if _, err := f.a.purgeAuxiliaryBatch(ctx, "00000000-0000-4000-8000-000000000099", "consultation_dedupe"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("missing tenant policy did not fail closed", err)
	}
}

func TestBoundedAggregateReportOneWeekPerCommit(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	if _, err := f.admin.Exec(ctx, `UPDATE privacy_settings SET created_at=now()-interval '60 days' WHERE organization_id=$1`, f.org); err != nil {
		t.Fatal(err)
	}
	var before, after int
	for range 2 {
		if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM aggregate_reports`).Scan(&before); err != nil {
			t.Fatal(err)
		}
		if count, err := f.a.buildAggregateReportBatch(ctx, f.org); err != nil || count != 1 {
			t.Fatal("report batch did not produce exactly one complete week", count, err)
		}
		if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM aggregate_reports`).Scan(&after); err != nil || after != before+1 {
			t.Fatal("report batch crossed its one-week commit bound", before, after, err)
		}
	}
	if err := f.a.buildAggregateReportBatches(ctx, f.org); err != nil {
		t.Fatal(err)
	}
	if count, err := f.a.buildAggregateReportBatch(ctx, f.org); err != nil || count != 0 {
		t.Fatal("complete report backlog was rebuilt", count, err)
	}
	var partial int
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM aggregate_reports WHERE week_start+interval '8 days'>clock_timestamp()`).Scan(&partial); err != nil || partial != 0 {
		t.Fatal("partial week published before late-arrival allowance", partial, err)
	}
}

// A week that someone else published meanwhile must not hide the next ones.
func TestBoundedAggregateReportContinuesAfterAConflict(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	for _, sql := range []string{
		`UPDATE privacy_settings SET created_at=now()-interval '60 days'`,
		`CREATE FUNCTION public.publish_first() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF pg_trigger_depth()=1 THEN INSERT INTO public.aggregate_reports SELECT NEW.*; END IF; RETURN NEW; END $$`,
		`CREATE TRIGGER publish_first BEFORE INSERT ON aggregate_reports FOR EACH ROW EXECUTE FUNCTION public.publish_first()`,
	} {
		if _, err := f.admin.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	defer f.admin.Exec(ctx, `DROP FUNCTION public.publish_first() CASCADE`)
	if err := f.a.buildAggregateReportBatches(ctx, f.org); err != nil {
		t.Fatal(err)
	}
	var published int
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM aggregate_reports`).Scan(&published); err != nil || published < 2 {
		t.Fatal("the backlog stopped at the first conflict", published, err)
	}
}

// Slices must neither lose nor count twice what a week holds, up to its very edges.
func TestBoundedAggregateReportReadsTheWholeWeek(t *testing.T) {
	f, _, device := privacyFixture(t)
	ctx := context.Background()
	if _, err := f.admin.Exec(ctx, `UPDATE privacy_settings SET created_at=now()-interval '60 days' WHERE organization_id=$1`, f.org); err != nil {
		t.Fatal(err)
	}
	start := weekStart(time.Now().UTC().Add(-24*time.Hour)).AddDate(0, 0, -7)
	end := start.AddDate(0, 0, 7)
	if _, err := f.admin.Exec(ctx, `WITH people AS (
 INSERT INTO collaborators(organization_id,id,subject,display_name,email,team)
 SELECT $1,gen_random_uuid(),repeat(md5('synthetic-slices-'||n),2),'Synthetic member','','Synthetic sliced team' FROM generate_series(1,5)n RETURNING id)
 INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,collaborator_id)
 SELECT $1,$2,gen_random_uuid(),at,'prompt','slices.example.invalid','browser','chrome','observed',1,12,'unknown',id
 FROM people CROSS JOIN unnest($3::timestamptz[]) at`, f.org, device, []time.Time{
		start.Add(-time.Microsecond), start, start.Add(time.Hour - time.Microsecond), start.Add(time.Hour), start.Add(75 * time.Hour), end.Add(-time.Microsecond), end}); err != nil {
		t.Fatal(err)
	}
	if err := f.a.buildAggregateReportBatches(ctx, f.org); err != nil {
		t.Fatal(err)
	}
	var cells, total int
	if err := f.admin.QueryRow(ctx, `SELECT
 (SELECT sum((c->>'prompts')::int) FROM jsonb_array_elements(report->'cells') c WHERE c->>'provider'='slices.example.invalid'),
 (SELECT (s->>'prompts')::int FROM jsonb_array_elements(report->'services') s WHERE s->>'provider'='slices.example.invalid')
 FROM aggregate_reports WHERE organization_id=$1 AND week_start=$2`, f.org, start).Scan(&cells, &total); err != nil || cells != 25 || total != 25 {
		t.Fatal("five people with five requests each within the week", cells, total, err)
	}
}

func TestBoundedAggregateReportFailureStillPurges(t *testing.T) {
	f, _, device := privacyFixture(t)
	ctx := context.Background()
	if _, err := f.admin.Exec(ctx, `UPDATE privacy_settings SET created_at=now()-interval '60 days' WHERE organization_id=$1`, f.org); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity)
 SELECT $1,$2,gen_random_uuid(),now()-make_interval(days=>retention_days+2),'prompt','expired.example.invalid','browser','chrome','observed',1,12,'unknown' FROM settings WHERE organization_id=$1`, f.org, device); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `ALTER TABLE aggregate_reports ADD CONSTRAINT refuse_reports CHECK(false) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	defer f.admin.Exec(ctx, `ALTER TABLE aggregate_reports DROP CONSTRAINT refuse_reports`)
	if err := f.a.purgeOrgRetention(ctx, f.org); err == nil || !strings.Contains(err.Error(), "refuse_reports") {
		t.Fatal("the report failure must still be reported", err)
	}
	var left int
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM shadow_events WHERE provider='expired.example.invalid'`).Scan(&left); err != nil || left != 0 {
		t.Fatal("expired events survived a failed report", left, err)
	}
}

func TestBoundedAuthenticationCleanupKeepsActiveAttempts(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	if err := f.a.cleanupExpiredAuthentication(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO login_attempts(state_hash,binding_hash,verifier,nonce,expires_at)
 SELECT decode(md5('synthetic-expired-attempt/'||n),'hex'),'\x0102'::bytea,'synthetic-verifier','synthetic-nonce',now()-interval '1 hour' FROM generate_series(1,5001)n
 UNION ALL SELECT '\x010203'::bytea,'\x0102','synthetic-verifier','synthetic-nonce',now()+interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int64{5000, 1, 0} {
		if count, err := f.a.cleanupAuthenticationBatch(ctx, "login_attempts"); err != nil || count != want {
			t.Fatal("authentication cleanup crossed its bound", count, want, err)
		}
	}
	var live int
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM login_attempts WHERE state_hash='\x010203'::bytea AND expires_at>now()`).Scan(&live); err != nil || live != 1 {
		t.Fatal("active sign-in attempt was deleted", live, err)
	}
	for _, name := range []string{"devices", "audit", "sessions;DROP TABLE users"} {
		if _, err := f.a.cleanupAuthenticationBatch(ctx, name); err == nil {
			t.Fatal("arbitrary authentication cleanup relation accepted", name)
		}
	}
}
