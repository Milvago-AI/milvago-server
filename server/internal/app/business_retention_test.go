package app

import (
	"context"
	"testing"
	"time"
)

func TestBusinessRetentionSnapshotsDoNotExtendExistingFacts(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=365 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	var callable bool
	if err := p.admin.QueryRow(ctx, `SELECT has_function_privilege($1,'public.business_fact_expiry()','EXECUTE')`, p.a.config.RuntimeRole).Scan(&callable); err != nil || callable {
		t.Fatal("runtime can call the expiry trigger directly", callable, err)
	}
	const report = "70000000-0000-4000-8000-000000000001"
	at := time.Now().UTC().Add(-60 * 24 * time.Hour).Truncate(time.Microsecond)
	if _, err := p.admin.Exec(ctx, `INSERT INTO detector_health(organization_id,device_id,id,payload,received_at) VALUES($1,$2,$3,'{}',$4)`, p.org, p.device, report, at); err != nil {
		t.Fatal(err)
	}
	var healthExpiry, historyExpiry time.Time
	if err := p.admin.QueryRow(ctx, `SELECT expires_at FROM detector_health WHERE id=$1`, report).Scan(&healthExpiry); err != nil || !healthExpiry.Equal(at.Add(365*24*time.Hour)) {
		t.Fatal("health did not snapshot its configured lifetime", healthExpiry, err)
	}
	const history = "70000000-0000-4000-8000-000000000002"
	if _, err := p.admin.Exec(ctx, `INSERT INTO discovery_events(organization_id,device_id,id,scope,entity_id,kind,occurred_at) VALUES($1,$2,$3,'endpoint','host/fixture','identified',$4)`, p.org, p.device, history, at); err != nil {
		t.Fatal(err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT expires_at FROM discovery_events WHERE id=$1`, history).Scan(&historyExpiry); err != nil || !historyExpiry.Equal(at.Add(365*24*time.Hour)) {
		t.Fatal("history did not snapshot its configured lifetime", historyExpiry, err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO discovery_events(organization_id,device_id,scope,entity_id,kind,occurred_at,expires_at) VALUES($1,$2,'endpoint','host/unbounded','identified',$3,'infinity')`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	var bounded bool
	if err := p.admin.QueryRow(ctx, `SELECT expires_at=occurred_at+interval '365 days' FROM discovery_events WHERE entity_id='host/unbounded'`).Scan(&bounded); err != nil || !bounded {
		t.Fatal("an explicit expiry exceeded the organization horizon", bounded, err)
	}
	// Emulate a report written before the expiry column existed, and a history
	// record with an explicitly shorter lifetime. A policy increase revives neither.
	if _, err := p.admin.Exec(ctx, `INSERT INTO detector_health(organization_id,device_id,id,payload,received_at) VALUES($1,$2,gen_random_uuid(),'{"legacy":true}',$3)`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE detector_health SET expires_at=NULL WHERE payload ? 'legacy'`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO discovery_events(organization_id,device_id,scope,entity_id,kind,occurred_at,expires_at) VALUES($1,$2,'endpoint','host/expired','identified',$3,$3::timestamptz+interval '30 days')`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=1095 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err := p.a.purgeOrgRetention(ctx, p.org); err != nil {
		t.Fatal(err)
	}
	var health, retained, expired int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM detector_health WHERE device_id=$1),(SELECT count(*) FROM discovery_events WHERE id=$2),(SELECT count(*) FROM discovery_events WHERE entity_id='host/expired')`, p.device, history).Scan(&health, &retained, &expired); err != nil || health != 1 || retained != 1 || expired != 0 {
		t.Fatal("retention deleted live facts or extended expired facts", health, retained, expired, err)
	}
	var after time.Time
	if err := p.admin.QueryRow(ctx, `SELECT expires_at FROM detector_health WHERE id=$1`, report).Scan(&after); err != nil || !after.Equal(healthExpiry) {
		t.Fatal("existing expiry changed after configuration increase", after, err)
	}
	// A subsequent reduction takes effect even on facts with a later snapshot.
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=30 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err := p.a.purgeOrgRetention(ctx, p.org); err != nil {
		t.Fatal(err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM detector_health WHERE device_id=$1)+(SELECT count(*) FROM discovery_events WHERE device_id=$1)`, p.device).Scan(&retained); err != nil || retained != 0 {
		t.Fatal("shorter policy did not expire facts", retained, err)
	}
}
