package app

import (
	"context"
	"testing"
	"time"
)

func TestPresenceReadmodelSourceIndexRetiresOnlyTheCoveredDuplicate(t *testing.T) {
	p, _ := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SET LOCAL lock_timeout='150ms'; SET LOCAL statement_timeout='5s'`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = initializeDataReadIndexes(ctx, tx); err != nil {
			t.Fatal(err)
		}
	}
	var retired, ready bool
	var lock, statement string
	if err = tx.QueryRow(ctx, `SELECT to_regclass('public.shadow_events_presence_inventory') IS NULL,
 (SELECT indisvalid AND indisready FROM pg_index WHERE indexrelid='public.shadow_events_presence_device_time'::regclass),current_setting('lock_timeout'),current_setting('statement_timeout')`).Scan(&retired, &ready, &lock, &statement); err != nil || !retired || !ready || lock != "150ms" || statement != "5s" {
		t.Fatal("source indexes regressed during an application restart", retired, ready, lock, statement, err)
	}
	_ = tx.Rollback(ctx)
	for _, index := range []string{"shadow_events_presence_device_time", "shadow_events_presence_cover"} {
		tx, err = p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `DROP INDEX public.`+index+`; CREATE INDEX `+index+` ON public.shadow_events(organization_id)`); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		err = initializePresenceSourceIndex(ctx, tx)
		_ = tx.Rollback(ctx)
		if err == nil {
			t.Fatal("a malformed source index was silently used or retired")
		}
	}
}

func TestPresenceReadmodelBackfillEnumeratesDeviceHoursAndKeepsLateZeroDevice(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector)
 SELECT $1,$2,md5('synthetic-device-hour-'||n)::uuid,$3::timestamptz+(n%10)*interval '1 hour','navigation','synthetic-backfill.example.invalid','browser','synthetic','observed',1,0,'unknown','presence' FROM generate_series(1,1000)n`, p.org, p.device, day); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM readmodel_work`); err != nil {
		t.Fatal(err)
	}
	first, err := presenceBackfillBatch(ctx, pool, p.org, day, 1)
	if err != nil || first.Roots != 1 || first.Queued != 10 || first.Completed {
		t.Fatal("backfill still advanced per source event instead of per device/hour", first, err)
	}
	zero := "00000000-0000-0000-0000-000000000000"
	if _, err = p.admin.Exec(ctx, `INSERT INTO devices(id,organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,$3,'','synthetic','1','approved')`, zero, p.org, hash(randomToken())); err != nil {
		t.Fatal(err)
	}
	late := *p
	late.device = zero
	seedPresenceReadmodel(t, &late, day.Add(time.Hour), 1001, "synthetic-backfill.example.invalid", "observed", "presence")
	last, err := presenceBackfillBatch(ctx, pool, p.org, day, 1)
	if err != nil || !last.Completed || last.Roots != 0 {
		t.Fatal("device seek repeated a completed device", last, err)
	}
	if _, err = processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil {
		t.Fatal(err)
	}
	var visits int
	if err = p.admin.QueryRow(ctx, `SELECT sum(visits) FROM readmodel_presence_days WHERE organization_id=$1 AND provider='synthetic-backfill.example.invalid'`, p.org).Scan(&visits); err != nil || visits != 1001 {
		t.Fatal("a newly admitted device behind the cursor escaped durable invalidation", visits, err)
	}
}

func TestPresenceReadmodelBackfillRestartsIncompleteLegacyEventCursor(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	for n := range 3 {
		seedPresenceReadmodel(t, p, day.Add(time.Duration(n)*time.Hour), n+1, "synthetic-legacy-cursor.example.invalid", "observed", "presence")
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM readmodel_work`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO readmodel_backfills(organization_id,model,day,device_id,event_id,cursor_set,completed,enumeration)
 VALUES($1,'presence_v2',$2,$3,'ffffffff-ffff-ffff-ffff-ffffffffffff',true,false,'events_v1')`, p.org, day, p.device); err != nil {
		t.Fatal(err)
	}
	result, err := presenceBackfillBatch(ctx, pool, p.org, day, 500)
	if err != nil || result.Roots != 1 || result.Queued != 3 || !result.Completed {
		t.Fatal("a legacy event cursor was mistaken for a complete device", result, err)
	}
	var enumeration, event string
	if err = p.admin.QueryRow(ctx, `SELECT enumeration,event_id::text FROM readmodel_backfills WHERE organization_id=$1 AND day=$2`, p.org, day).Scan(&enumeration, &event); err != nil || enumeration != "device_hours_v1" || event != "00000000-0000-0000-0000-000000000000" {
		t.Fatal("legacy cursor migration was not durable", enumeration, event, err)
	}
}
