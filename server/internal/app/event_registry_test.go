package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestEventRegistryAtomicReplayAndIsolation(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	const device = "50000000-0000-4000-8000-000000000001"
	const event = "50000000-0000-4000-8000-000000000002"
	if _, err := f.admin.Exec(ctx, `INSERT INTO devices(organization_id,id,credential_hash,hostname,platform,version,status) VALUES($1,$2,decode(repeat('ab',32),'hex'),'Synthetic registry host','test','test','approved')`, f.org, device); err != nil {
		t.Fatal(err)
	}
	insert := `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity) VALUES($1,$2,$3,$4,'navigation','chatgpt.com','chrome','browser','observed',1,0,'normal') ON CONFLICT DO NOTHING`
	at := time.Now().UTC().Truncate(time.Microsecond)
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	if tag, err := tx.Exec(ctx, insert, f.org, device, event, at); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("initial insert", tag, err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO shadow_content(event_occurred_at,organization_id,device_id,event_id,encrypted,expires_at) VALUES(public.retained_event_time($1,$2,$3),$1,$2,$3,'\x0102',now()+interval '1 day')`, f.org, device, event); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var located time.Time
	if err = f.admin.QueryRow(ctx, `SELECT occurred_at FROM event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3`, f.org, device, event).Scan(&located); err != nil || !located.Equal(at) {
		t.Fatal("wrong locator", located, err)
	}
	var retained *time.Time
	if err = f.admin.QueryRow(ctx, `SELECT public.retained_event_time($1,$2,$3)`, f.org, device, event).Scan(&retained); err != nil || retained == nil || !retained.Equal(at) {
		t.Fatal("retained fact locator was unavailable", retained, err)
	}
	// Changed timestamps must not route a replay into a different future partition.
	if tag, err := f.admin.Exec(ctx, insert, f.org, device, event, at.Add(time.Hour)); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("changed-time replay accepted", tag, err)
	}
	if _, err = f.admin.Exec(ctx, `DELETE FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, f.org, device, event); err != nil {
		t.Fatal(err)
	}
	if tag, err := f.admin.Exec(ctx, insert, f.org, device, event, at); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("purged fact resurrected", tag, err)
	}
	if err = f.admin.QueryRow(ctx, `SELECT public.retained_event_time($1,$2,$3)`, f.org, device, event).Scan(&retained); err != nil || retained != nil {
		t.Fatal("purged registry tombstone exposed a retained locator", retained, err)
	}
	var contents int
	if err = f.admin.QueryRow(ctx, `SELECT count(*) FROM shadow_content WHERE event_id=$1`, event).Scan(&contents); err != nil || contents != 0 {
		t.Fatal("purged content survived", contents, err)
	}
	// Losing the transaction loses both the fact and its reservation.
	const aborted = "50000000-0000-4000-8000-000000000003"
	tx, err = tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, insert, f.org, device, aborted, at); err != nil {
		t.Fatal(err)
	}
	tx.Rollback(ctx)
	var reserved bool
	if err = f.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM event_registry WHERE event_id=$1)`, aborted).Scan(&reserved); err != nil || reserved {
		t.Fatal("rolled-back reservation survived", reserved, err)
	}
	if tag, err := f.admin.Exec(ctx, insert, f.org, device, aborted, at); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("retry after rollback lost", tag, err)
	}
	if _, err = f.admin.Exec(ctx, `UPDATE shadow_events SET occurred_at=occurred_at+interval '1 second' WHERE id=$1`, aborted); err == nil {
		t.Fatal("event timestamp was mutable")
	}
	var writable, callable bool
	if err = f.a.db.QueryRow(ctx, `SELECT has_table_privilege(current_user,'public.event_registry','INSERT,UPDATE,DELETE'),has_function_privilege(current_user,'public.register_shadow_event()','EXECUTE')`).Scan(&writable, &callable); err != nil || writable || callable {
		t.Fatal("registry runtime boundary weakened", writable, callable, err)
	}
	if _, err = f.admin.Exec(ctx, `SELECT set_config('milvago.organization_id','50000000-0000-4000-8000-000000000099',false)`); err != nil {
		t.Fatal(err)
	}
	var visible int
	if err = f.admin.QueryRow(ctx, `SELECT count(*) FROM event_registry`).Scan(&visible); err != nil || visible != 0 {
		t.Fatal("registry crossed tenant", visible, err)
	}
	if err = f.admin.QueryRow(ctx, `SELECT public.retained_event_time($1,$2,$3)`, f.org, device, aborted).Scan(&retained); err != nil || retained != nil {
		t.Fatal("security-definer fact locator crossed tenant context", retained, err)
	}
	if _, err = f.admin.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, f.org); err != nil {
		t.Fatal(err)
	}
	// A direct leaf access has default-deny RLS, including for its owner.
	var leaf string
	if err = f.admin.QueryRow(ctx, `SELECT c.relname FROM event_registry r JOIN pg_class c ON c.oid=r.tableoid LIMIT 1`).Scan(&leaf); err != nil {
		t.Fatal(err)
	}
	if err = f.admin.QueryRow(ctx, `SELECT count(*) FROM `+pgx.Identifier{"public", leaf}.Sanitize()).Scan(&visible); err != nil || visible != 0 {
		t.Fatal("leaf bypassed parent RLS", visible, err)
	}
}

func TestEventRegistryResumableBackfill(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	const device = "50000000-0000-4000-8000-000000000001"
	if _, err := f.admin.Exec(ctx, `INSERT INTO devices(organization_id,id,credential_hash,hostname,platform,version,status) VALUES($1,$2,decode(repeat('ab',32),'hex'),'Synthetic registry host','test','test','approved')`, f.org, device); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity) SELECT $1,$2,md5('registry-'||n)::uuid,now()-n*interval '1 hour','navigation','chatgpt.com','chrome','browser','observed',1,0,'normal' FROM generate_series(1,5)n`, f.org, device); err != nil {
		t.Fatal(err)
	}
	const zero = "00000000-0000-0000-0000-000000000000"
	if _, err := f.admin.Exec(ctx, `INSERT INTO devices(organization_id,id,credential_hash,hostname,platform,version,status) VALUES($1,$2,decode(repeat('cd',32),'hex'),'Synthetic zero host','test','test','approved')`, f.org, zero); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity) VALUES($1,$2,$2,now(),'navigation','chatgpt.com','chrome','browser','observed',1,0,'normal')`, f.org, zero); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `DELETE FROM event_registry;
 UPDATE storage_backfills SET completed=false,organization_id='00000000-0000-0000-0000-000000000000',device_id='00000000-0000-0000-0000-000000000000',report_id='00000000-0000-0000-0000-000000000000' WHERE task='event_registry_v1'`); err != nil {
		t.Fatal(err)
	}
	if done, err := storageBackfillBatch(ctx, f.admin, "event_registry_v1", 2); err != nil || done {
		t.Fatal(done, err)
	}
	var count int
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM event_registry`).Scan(&count); err != nil || count != 2 {
		t.Fatal("checkpoint", count, err)
	}
	if err := resumeStorageBackfills(ctx, f.admin); err != nil {
		t.Fatal(err)
	}
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM shadow_events e JOIN event_registry r ON (r.organization_id,r.device_id,r.event_id,r.occurred_at)=(e.organization_id,e.device_id,e.id,e.occurred_at)`).Scan(&count); err != nil || count != 6 {
		t.Fatal("resumed locators", count, err)
	}
	if _, err := storageBackfillBatch(ctx, f.admin, "invalid", 1); err == nil {
		t.Fatal("unknown backfill accepted")
	}
}
