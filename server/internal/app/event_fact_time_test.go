package app

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestEventFactTimeProtectsContentLocatorAndCascade(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	event := x.events[0]
	x.call(t, x.events[:1], 200)
	var anchored, callable bool
	if err := x.f.admin.QueryRow(ctx, `SELECT c.event_occurred_at=e.occurred_at FROM shadow_content c JOIN shadow_events e ON (e.organization_id,e.device_id,e.id)=(c.organization_id,c.device_id,c.event_id) WHERE c.event_id=$1`, event.ID).Scan(&anchored); err != nil || !anchored {
		t.Fatal("atomic ingestion did not bind content to its event time", anchored, err)
	}
	if err := x.f.admin.QueryRow(ctx, `SELECT has_function_privilege($1,'public.bind_event_fact_time()','EXECUTE')`, x.f.a.config.RuntimeRole).Scan(&callable); err != nil || callable {
		t.Fatal("runtime can execute the fact locator trigger directly", callable, err)
	}
	tx, err := tenantTx(ctx, x.f.a.db, x.f.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `UPDATE shadow_content SET event_occurred_at=event_occurred_at+interval '1 day' WHERE event_id=$1`, event.ID)
	tx.Rollback(ctx)
	if err == nil {
		t.Fatal("content moved to a forged event partition")
	}
	if _, err := x.f.admin.Exec(ctx, `DELETE FROM shadow_events WHERE id=$1`, event.ID); err != nil {
		t.Fatal(err)
	}
	var registry, content int
	if err := x.f.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM event_registry WHERE event_id=$1),(SELECT count(*) FROM shadow_content WHERE event_id=$1)`, event.ID).Scan(&registry, &content); err != nil || registry != 1 || content != 0 {
		t.Fatal("fact deletion lost its tombstone or left content", registry, content, err)
	}
	tx, err = tenantTx(ctx, x.f.a.db, x.f.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO shadow_content(event_occurred_at,organization_id,device_id,event_id,encrypted,expires_at) VALUES($4,$1,$2,$3,'\x0102',now()+interval '1 hour')`, x.f.org, x.device, event.ID, event.OccurredAt)
	tx.Rollback(ctx)
	var foreignKey *pgconn.PgError
	if !errors.As(err, &foreignKey) || foreignKey.Code != "23503" {
		t.Fatal("a surviving registry entry admitted content without a retained fact", err)
	}
}

func TestEventFactTimeBackfillsResumeIncludingZeroIdentity(t *testing.T) {
	p := newProjectionFixture(t)
	flattenFactStorageFixture(t, p)
	flattenDLPStorageFixture(t, p)
	ctx := context.Background()
	zero := "00000000-0000-0000-0000-000000000000"
	if _, err := p.admin.Exec(ctx, `INSERT INTO devices(organization_id,id,credential_hash,hostname,platform,version,status) VALUES($1,$2,$3,'Synthetic time host','test','test','approved')`, p.org, zero, hash(randomToken())); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity) VALUES($1,$2,$2,now(),'navigation','chatgpt.com','chrome','browser','observed',1,0,'normal')`, p.org, zero); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_content(event_occurred_at,organization_id,device_id,event_id,encrypted,expires_at) VALUES(public.retained_event_time($1,$2,$2),$1,$2,$2,'\x0102',now()+interval '1 hour')`, p.org, zero); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_decisions(organization_id,id,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at) VALUES($1,$2,'browser',repeat('a',64),$3,$4,'block','not_sent','[]',now()+interval '1 hour'),($1,gen_random_uuid(),'browser',repeat('a',64),NULL,NULL,'observe','unknown','[]',now()+interval '1 hour')`, p.org, zero, p.device, p.event); err != nil {
		t.Fatal(err)
	}
	// Emulate rows collected before the locator columns existed. Only the
	// migration principal can disable these triggers in the disposable fixture.
	if _, err := p.admin.Exec(ctx, `ALTER TABLE shadow_content DISABLE TRIGGER bind_event_fact_time;
ALTER TABLE dlp_decisions DISABLE TRIGGER bind_event_fact_time;
UPDATE shadow_content SET event_occurred_at=NULL;
UPDATE dlp_decisions SET event_occurred_at=NULL;
ALTER TABLE shadow_content ENABLE TRIGGER bind_event_fact_time;
ALTER TABLE dlp_decisions ENABLE TRIGGER bind_event_fact_time;
UPDATE storage_backfills SET completed=false,cursor_set=false,organization_id='00000000-0000-0000-0000-000000000000',device_id='00000000-0000-0000-0000-000000000000',report_id='00000000-0000-0000-0000-000000000000' WHERE task IN ('content_event_time_v1','dlp_event_time_v1')`); err != nil {
		t.Fatal(err)
	}
	for _, task := range []string{"content_event_time_v1", "dlp_event_time_v1"} {
		if done, err := storageBackfillBatch(ctx, p.admin, task, 1); err != nil || done {
			t.Fatal("first batch did not commit a resumable checkpoint", task, done, err)
		}
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := storageBackfillBatch(canceled, p.admin, task, 1); !errors.Is(err, context.Canceled) {
			t.Fatal("canceled locator backfill did not stop", task, err)
		}
	}
	if err := resumeStorageBackfills(ctx, p.admin); err != nil {
		t.Fatal(err)
	}
	var content, decisions, missing int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM shadow_content WHERE device_id=$1 AND event_id=$1 AND event_occurred_at IS NOT NULL),(SELECT count(*) FROM dlp_decisions WHERE event_occurred_at IS NOT NULL),(SELECT count(*) FROM storage_backfills WHERE NOT completed)`, zero).Scan(&content, &decisions, &missing); err != nil || content != 1 || decisions != 2 || missing != 0 {
		t.Fatal("locator backfill lost the zero identity or a standalone decision", content, decisions, missing, err)
	}
}
