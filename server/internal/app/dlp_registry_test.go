package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestDLPRegistryKeepsBothUniqueKeysAndNoUnusedReceipts(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy) SELECT $1,repeat(c,64),'{}' FROM (VALUES('a'),('b'))s(c) ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	insert := `INSERT INTO dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at) VALUES($1,$2,$3,'browser',$4,$5,$6,'observe','prepared','[]',now()+interval '1 day') ON CONFLICT DO NOTHING`
	id := "00000000-0000-0000-0000-000000000000"
	duplicate := "c0000000-0000-4000-8000-000000000001"
	second := "c0000000-0000-4000-8000-000000000002"
	if tag, err := p.admin.Exec(ctx, insert, p.org, id, at, repeatForDLPTest("a"), p.device, p.event); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("initial decision was not committed", tag, err)
	}
	if tag, err := p.admin.Exec(ctx, insert, p.org, duplicate, at.Add(time.Hour), repeatForDLPTest("a"), p.device, p.event); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("event fingerprint acquired a second decision", tag, err)
	}
	var unused int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM dlp_registry WHERE id=$1`, duplicate).Scan(&unused); err != nil || unused != 0 {
		t.Fatal("duplicate event key allocated an unused UUID receipt", unused, err)
	}
	if tag, err := p.admin.Exec(ctx, insert, p.org, id, at.Add(24*time.Hour), repeatForDLPTest("b"), p.device, p.event); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("decision ID escaped uniqueness through its date", tag, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM dlp_event_registry WHERE policy_fingerprint=decode(repeat('b',64),'hex')`).Scan(&unused); err != nil || unused != 0 {
		t.Fatal("UUID conflict left a false event reservation", unused, err)
	}
	if tag, err := p.admin.Exec(ctx, insert, p.org, second, at.Add(24*time.Hour), repeatForDLPTest("b"), p.device, p.event); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("UUID conflict blocked a later legitimate event key", tag, err)
	}
	var retained int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.retained_dlp_keys($1,$2,$3)`, p.org, p.device, p.event).Scan(&retained); err != nil || retained != 2 {
		t.Fatal("stable DLP locators lost original decision dates", retained, err)
	}
	_, err := p.admin.Exec(ctx, `UPDATE dlp_decisions SET occurred_at=occurred_at+interval '1 day' WHERE id=$1`, second)
	var immutable *pgconn.PgError
	if !errors.As(err, &immutable) || immutable.Code != "22023" {
		t.Fatal("DLP identity changed its routing time", err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE dlp_decisions SET delivery='observed' WHERE id=$1`, second); err != nil {
		t.Fatal("immutable identity blocked legitimate custody completion", err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM dlp_decisions WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if tag, err := p.admin.Exec(ctx, insert, p.org, duplicate, at.Add(48*time.Hour), repeatForDLPTest("a"), p.device, p.event); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("purged event decision was resurrected", tag, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.retained_dlp_keys($1,$2,$3)`, p.org, p.device, p.event).Scan(&retained); err != nil || retained != 1 {
		t.Fatal("purged receipt exposed a retained DLP locator", retained, err)
	}
	other, err := tenantTx(ctx, p.a.db, "c0000000-0000-4000-8000-000000000099")
	if err != nil {
		t.Fatal(err)
	}
	err = other.QueryRow(ctx, `SELECT count(*) FROM public.retained_dlp_keys($1,$2,$3)`, p.org, p.device, p.event).Scan(&retained)
	other.Rollback(ctx)
	if err != nil || retained != 0 {
		t.Fatal("DLP locator crossed tenant context", retained, err)
	}
	for _, standalone := range []string{"c0000000-0000-4000-8000-000000000006", "c0000000-0000-4000-8000-000000000007"} {
		if tag, err := p.admin.Exec(ctx, insert, p.org, standalone, at, repeatForDLPTest("a"), nil, nil); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("registry changed NULLS DISTINCT semantics for standalone decisions", tag, err)
		}
	}
}

func repeatForDLPTest(c string) string {
	var value string
	for range 64 {
		value += c
	}
	return value
}

func TestDLPRegistryForeignKeyFailureRollsBackBothReservations(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	event := "c0000000-0000-4000-8000-000000000003"
	decision := "c0000000-0000-4000-8000-000000000004"
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity) VALUES($1,$2,$3,now(),'navigation','chatgpt.com','chrome','browser','observed',1,0,'normal')`, p.org, p.device, event); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM shadow_events WHERE id=$1`, event); err != nil {
		t.Fatal(err)
	}
	_, err := p.admin.Exec(ctx, `INSERT INTO dlp_decisions(organization_id,id,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at) VALUES($1,$2,'browser',repeat('a',64),$3,$4,'observe','unknown','[]',now()+interval '1 day')`, p.org, decision, p.device, event)
	var missing *pgconn.PgError
	if !errors.As(err, &missing) || missing.Code != "23503" {
		t.Fatal("DLP receipt replaced the required retained event reference", err)
	}
	var ids, keys int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM dlp_registry WHERE id=$1),(SELECT count(*) FROM dlp_event_registry WHERE event_id=$2)`, decision, event).Scan(&ids, &keys); err != nil || ids != 0 || keys != 0 {
		t.Fatal("failed fact left a UUID or event receipt", ids, keys, err)
	}
	var direct, callable bool
	if err := p.a.db.QueryRow(ctx, `SELECT has_table_privilege(current_user,'public.dlp_registry','SELECT,INSERT,UPDATE,DELETE') OR has_table_privilege(current_user,'public.dlp_event_registry','SELECT,INSERT,UPDATE,DELETE'),has_function_privilege(current_user,'public.register_dlp_decision()','EXECUTE')`).Scan(&direct, &callable); err != nil || direct || callable {
		t.Fatal("runtime can alter DLP uniqueness receipts", direct, callable, err)
	}
}

func TestDLPRegistryBackfillResumesAndRejectsConflictingKeys(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy) SELECT id,md5('synthetic-dlp-backfill/'||n)||md5('synthetic-dlp-backfill/'||n),'{}' FROM organizations CROSS JOIN generate_series(0,2)n;
ALTER TABLE dlp_decisions DISABLE TRIGGER register_dlp_decision;
INSERT INTO dlp_decisions(organization_id,id,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 SELECT e.organization_id,lpad(n::text,32,'0')::uuid,'browser',md5('synthetic-dlp-backfill/'||n)||md5('synthetic-dlp-backfill/'||n),CASE WHEN n=2 THEN NULL ELSE e.device_id END,CASE WHEN n=2 THEN NULL ELSE e.id END,'observe','unknown','[]',now()+interval '1 day'
 FROM (SELECT organization_id,device_id,id FROM shadow_events ORDER BY id LIMIT 1)e CROSS JOIN generate_series(0,2)n;
ALTER TABLE dlp_decisions ENABLE TRIGGER register_dlp_decision;
UPDATE storage_backfills SET completed=false,cursor_set=false,organization_id='00000000-0000-0000-0000-000000000000',device_id='00000000-0000-0000-0000-000000000000',report_id='00000000-0000-0000-0000-000000000000' WHERE task='dlp_registry_v1'`); err != nil {
		t.Fatal(err)
	}
	if done, err := storageBackfillBatch(ctx, p.admin, "dlp_registry_v1", 1); err != nil || done {
		t.Fatal("DLP registry lost its first bounded checkpoint", done, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := storageBackfillBatch(canceled, p.admin, "dlp_registry_v1", 1); !errors.Is(err, context.Canceled) {
		t.Fatal("DLP copy ignored cancellation", err)
	}
	if err := resumeStorageBackfills(ctx, p.admin); err != nil {
		t.Fatal(err)
	}
	var ids, keys int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM dlp_registry),(SELECT count(*) FROM dlp_event_registry)`).Scan(&ids, &keys); err != nil || ids != 3 || keys != 2 {
		t.Fatal("DLP copy lost zero identity or standalone semantics", ids, keys, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE dlp_event_registry SET decision_id='c0000000-0000-4000-8000-000000000099' WHERE decision_id='00000000-0000-0000-0000-000000000000'; UPDATE storage_backfills SET completed=false,cursor_set=false WHERE task='dlp_registry_v1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := storageBackfillBatch(ctx, p.admin, "dlp_registry_v1", 1); err == nil {
		t.Fatal("DLP copy silently replaced a conflicting event identity")
	}
}
