package app

import (
	"context"
	"testing"
	"time"
)

func TestPresenceReadmodelBackfillResumesZeroCursorAndCoverage(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	zero := "00000000-0000-0000-0000-000000000000"
	if _, err := p.admin.Exec(ctx, `INSERT INTO devices(id,organization_id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,$3,'Synthetic zero device','test','0.7.0','approved')`, zero, p.org, hash(randomToken())); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector)
 VALUES($1,$2,$2,$3,'navigation','zero.example.invalid','browser','chrome','observed',1,0,'unknown','presence')`, p.org, zero, day.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	seedPresenceReadmodel(t, p, day.Add(2*time.Hour), 1, "one.example.invalid", "observed", "presence")
	seedPresenceReadmodel(t, p, day.AddDate(0, 0, -1), 2, "outside.example.invalid", "observed", "presence")
	seedPresenceReadmodel(t, p, day.Add(2*time.Hour), 3, "ignored.example.invalid", "observed", "network")
	// Simulate installing the source trigger after existing facts. The backfill
	// must enqueue those facts itself rather than relying on the fixture trigger.
	if _, err := p.admin.Exec(ctx, `DELETE FROM readmodel_work`); err != nil {
		t.Fatal(err)
	}
	first, err := presenceBackfillBatch(ctx, pool, p.org, day, 1)
	if err != nil || first.Roots != 1 || first.Queued != 1 || first.Completed {
		t.Fatal("first bounded batch missed zero-UUID source", first, err)
	}
	var device, event string
	var set, complete bool
	if err = p.admin.QueryRow(ctx, `SELECT device_id::text,event_id::text,cursor_set,completed FROM readmodel_backfills WHERE day=$1`, day).Scan(&device, &event, &set, &complete); err != nil || device != zero || event != zero || !set || complete {
		t.Fatal("zero UUID was confused with an unset checkpoint", device, event, set, complete, err)
	}
	second, err := presenceBackfillBatch(ctx, pool, p.org, day, 1)
	if err != nil || second.Roots != 1 || second.Queued != 1 || second.Completed {
		t.Fatal("resumed batch repeated or skipped source", second, err)
	}
	last, err := presenceBackfillBatch(ctx, pool, p.org, day, 1)
	if err != nil || last.Roots != 0 || last.Queued != 0 || !last.Completed {
		t.Fatal("finished day did not commit coverage", last, err)
	}
	if again, err := presenceBackfillBatch(ctx, pool, p.org, day, 1); err != nil || !again.Completed || again.Roots != 0 || again.Queued != 0 {
		t.Fatal("completed coverage restarted its source scan", again, err)
	}
	for range 2 {
		if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || !result.Published {
			t.Fatal(result, err)
		}
	}
	var visits int
	if err = p.admin.QueryRow(ctx, `SELECT sum(visits) FROM readmodel_presence_hours`).Scan(&visits); err != nil || visits != 2 {
		t.Fatal("backfill included wrong day/detector or omitted retained source", visits, err)
	}
	other, err := tenantTx(ctx, pool, "d7000000-0000-4000-8000-000000000099")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Rollback(ctx)
	var count int
	if err = other.QueryRow(ctx, `SELECT count(*) FROM readmodel_backfills`).Scan(&count); err != nil || count != 0 {
		t.Fatal("coverage cursor leaked across organizations", count, err)
	}
	if _, err = p.a.db.Exec(ctx, `SELECT * FROM readmodel_backfills`); err == nil {
		t.Fatal("API role read private backfill state")
	}
}

func TestPresenceReadmodelBackfillRollsBackWithQueueFailure(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	seedPresenceReadmodel(t, p, day.Add(time.Hour), 1, "one.example.invalid", "observed", "presence")
	if _, err := p.admin.Exec(ctx, `DELETE FROM readmodel_work;
 CREATE FUNCTION public.synthetic_refuse_readmodel_work() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic enqueue failure'; END $$;
 CREATE TRIGGER synthetic_refuse_readmodel_work BEFORE INSERT ON readmodel_work FOR EACH ROW EXECUTE FUNCTION public.synthetic_refuse_readmodel_work()`); err != nil {
		t.Fatal(err)
	}
	if _, err := presenceBackfillBatch(ctx, pool, p.org, day, 500); err == nil {
		t.Fatal("failed enqueue committed a cursor")
	}
	var count int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_backfills`).Scan(&count); err != nil || count != 0 {
		t.Fatal("failed queue write advanced durable coverage", count, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER synthetic_refuse_readmodel_work ON readmodel_work; DROP FUNCTION public.synthetic_refuse_readmodel_work()`); err != nil {
		t.Fatal(err)
	}
	if result, err := presenceBackfillBatch(ctx, pool, p.org, day, 500); err != nil || result.Roots != 1 || result.Queued != 1 || !result.Completed {
		t.Fatal("backfill could not resume its failed batch", result, err)
	}
	for _, limit := range []int{-1, 0, 501} {
		if _, err := presenceBackfillBatch(ctx, nil, p.org, day, limit); err == nil {
			t.Fatal("invalid backfill bound accepted")
		}
	}
	if _, err := presenceBackfillBatch(ctx, nil, p.org, day.Add(time.Minute), 1); err == nil {
		t.Fatal("non-UTC day boundary accepted")
	}
	for _, outside := range []time.Time{day.AddDate(0, 0, -maxDataRetentionDays-1), day.AddDate(0, 0, 4)} {
		if _, err := presenceBackfillBatch(ctx, pool, p.org, outside, 1); err == nil {
			t.Fatal("backfill outside admission horizon accepted")
		}
	}
	// A cancelled batch cannot erase the completed cursor or enqueue more work.
	cancelled, stop := context.WithCancel(ctx)
	stop()
	if _, err := presenceBackfillBatch(cancelled, pool, p.org, day, 1); err == nil {
		t.Fatal("cancelled backfill accepted")
	}
}

func TestPresenceReadmodelBackfillEnumeratesHoursWithoutSkippingEmptyDevices(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	if _, err := p.admin.Exec(ctx, `INSERT INTO devices(id,organization_id,credential_hash,hostname,platform,version,status)
 SELECT ('d7100000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$1,sha256($2::bytea||convert_to(n::text,'UTF8')),'Synthetic hour enumeration','test','0.7.0','approved'
 FROM generate_series(1,9) input(n)`, p.org, hash(randomToken())); err != nil {
		t.Fatal(err)
	}
	// Odd devices span all 24 hours with duplicate providers in each hour;
	// intervening empty devices must still advance the device cursor.
	if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector)
 SELECT $1,('d7100000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,
 ('d7200000-0000-4000-8000-'||lpad((n*1000+h*10+copy)::text,12,'0'))::uuid,
 $2::timestamptz+h*interval '1 hour'+copy*interval '1 second',
 'navigation','synthetic-hours.example.invalid','browser','chrome','observed',1,0,'unknown',
 CASE WHEN n%2=1 THEN 'presence' ELSE 'network' END
 FROM generate_series(1,9) devices(n) CROSS JOIN generate_series(0,23) hours(h) CROSS JOIN generate_series(1,3) copies(copy)`, p.org, day); err != nil {
		t.Fatal(err)
	}
	seedPresenceReadmodel(t, p, day.Add(-time.Microsecond), 901, "outside.example.invalid", "observed", "presence")
	seedPresenceReadmodel(t, p, day.Add(24*time.Hour), 902, "outside.example.invalid", "observed", "presence")
	if _, err := p.admin.Exec(ctx, `DELETE FROM readmodel_work WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	var expectedDevices int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM devices WHERE organization_id=$1`, p.org).Scan(&expectedDevices); err != nil {
		t.Fatal(err)
	}
	roots, queued, completed := 0, int64(0), false
	for range expectedDevices + 1 {
		pass, err := presenceBackfillBatch(ctx, pool, p.org, day, 2)
		if err != nil || pass.Roots > 2 || pass.Queued > 48 {
			t.Fatal("hour enumeration exceeded its device/hour bound", pass, err)
		}
		roots += pass.Roots
		queued += pass.Queued
		if pass.Completed {
			completed = true
			break
		}
	}
	if !completed || roots != expectedDevices || queued != 120 {
		t.Fatal("hour enumeration skipped empty devices, duplicated hours or included another day/detector", roots, expectedDevices, queued, completed)
	}
	var difference int
	if err := p.admin.QueryRow(ctx, `WITH expected AS (
 SELECT DISTINCT device_id,date_trunc('hour',occurred_at,'UTC') bucket_start FROM shadow_events
 WHERE organization_id=$1 AND detector='presence' AND occurred_at>=$2 AND occurred_at<$3
 ), actual AS (SELECT device_id,bucket_start FROM readmodel_work WHERE organization_id=$1 AND family='shadow'),
 difference AS ((SELECT * FROM expected EXCEPT SELECT * FROM actual) UNION ALL (SELECT * FROM actual EXCEPT SELECT * FROM expected))
 SELECT count(*) FROM difference`, p.org, day, day.Add(24*time.Hour)).Scan(&difference); err != nil || difference != 0 {
		t.Fatal("queued hour keys differ from retained source", difference, err)
	}
}
