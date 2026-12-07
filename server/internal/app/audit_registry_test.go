package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestAuditRegistryPreservesGlobalIdentityAndOutboxBinding(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	id := "a0000000-0000-4000-8000-000000000001"
	at := time.Now().UTC().AddDate(0, 0, -800).Truncate(time.Microsecond)
	insert := `INSERT INTO audit(organization_id,id,occurred_at,actor,action,target) VALUES($1,$2,$3,'synthetic','synthetic.test','fixture')`
	if _, err := p.admin.Exec(ctx, insert, p.org, id, at); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, insert, p.org, id, time.Now()); err == nil {
		t.Fatal("audit identity was reused with another timestamp")
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO privacy_audit_outbox(organization_id,audit_id,configuration_key) VALUES($1,$2,'synthetic-key')`, p.org, id); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	var anchor time.Time
	if err = tx.QueryRow(ctx, `SELECT audit_occurred_at FROM privacy_audit_outbox WHERE audit_id=$1`, id).Scan(&anchor); err != nil || !anchor.Equal(at) {
		tx.Rollback(ctx)
		t.Fatal("outbox was not bound to its immutable audit time", anchor, err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	_, err = p.admin.Exec(ctx, `UPDATE privacy_audit_outbox SET audit_occurred_at=audit_occurred_at+interval '1 day' WHERE audit_id=$1`, id)
	var immutable *pgconn.PgError
	if !errors.As(err, &immutable) || immutable.Code != "22023" {
		t.Fatal("audit outbox changed its fact locator", err)
	}
	other, err := tenantTx(ctx, p.a.db, "a0000000-0000-4000-8000-000000000099")
	if err != nil {
		t.Fatal(err)
	}
	var hidden *time.Time
	err = other.QueryRow(ctx, `SELECT public.retained_audit_time($1,$2)`, p.org, id).Scan(&hidden)
	other.Rollback(ctx)
	if err != nil || hidden != nil {
		t.Fatal("security-definer audit locator crossed tenant boundary", hidden, err)
	}
	var readable, callable bool
	if err = p.a.db.QueryRow(ctx, `SELECT has_table_privilege(current_user,'public.audit_registry','SELECT,INSERT,UPDATE,DELETE'),has_function_privilege(current_user,'public.register_audit_fact()','EXECUTE') OR has_function_privilege(current_user,'public.bind_privacy_audit_time()','EXECUTE')`).Scan(&readable, &callable); err != nil || readable || callable {
		t.Fatal("runtime bypasses audit locator boundary", readable, callable, err)
	}
	tx, err = tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.purge_audit_before',$1,true)`, time.Now().UTC().AddDate(0, 0, -730).Format(time.RFC3339)); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if tag, err := tx.Exec(ctx, `DELETE FROM audit WHERE id=$1`, id); err != nil || tag.RowsAffected() != 1 {
		tx.Rollback(ctx)
		t.Fatal("authorized audit retention did not delete its old fact", tag, err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var receipts, outbox int
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_registry WHERE id=$1),(SELECT count(*) FROM privacy_audit_outbox WHERE audit_id=$1),public.retained_audit_time($2,$1)`, id, p.org).Scan(&receipts, &outbox, &hidden); err != nil || receipts != 1 || outbox != 0 || hidden != nil {
		t.Fatal("purge lost identity receipt or left a usable outbox reference", receipts, outbox, hidden, err)
	}
	_, err = p.admin.Exec(ctx, `INSERT INTO privacy_audit_outbox(organization_id,audit_id,configuration_key) VALUES($1,$2,'synthetic-key')`, p.org, id)
	var missing *pgconn.PgError
	if !errors.As(err, &missing) || missing.Code != "23503" {
		t.Fatal("audit tombstone admitted outbox without a retained audit fact", err)
	}
	aborted := "a0000000-0000-4000-8000-000000000002"
	tx, err = tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, insert, p.org, aborted, time.Now()); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	tx.Rollback(ctx)
	var reserved bool
	if err = p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit_registry WHERE id=$1)`, aborted).Scan(&reserved); err != nil || reserved {
		t.Fatal("rolled-back audit kept its reservation", reserved, err)
	}
}

func TestAuditRegistryBackfillsResumeFromZeroAndRejectConflict(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `ALTER TABLE audit DISABLE TRIGGER register_audit_fact;
ALTER TABLE privacy_audit_outbox DISABLE TRIGGER bind_privacy_audit_time;
INSERT INTO audit(organization_id,id,actor,action,target) SELECT o.id,lpad(n::text,32,'0')::uuid,'synthetic','synthetic.legacy','fixture' FROM organizations o CROSS JOIN generate_series(0,2)n;
INSERT INTO privacy_audit_outbox(organization_id,audit_id,configuration_key) SELECT organization_id,id,'synthetic-key' FROM audit WHERE id IN ('00000000-0000-0000-0000-000000000000','00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002');
ALTER TABLE audit ENABLE TRIGGER register_audit_fact;
ALTER TABLE privacy_audit_outbox ENABLE TRIGGER bind_privacy_audit_time;
UPDATE storage_backfills SET completed=false,cursor_set=false,organization_id='00000000-0000-0000-0000-000000000000',device_id='00000000-0000-0000-0000-000000000000',report_id='00000000-0000-0000-0000-000000000000' WHERE task IN ('audit_registry_v1','audit_outbox_time_v1')`); err != nil {
		t.Fatal(err)
	}
	if done, err := storageBackfillBatch(ctx, p.admin, "audit_registry_v1", 1); err != nil || done {
		t.Fatal("audit receipt did not keep its first checkpoint", done, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := storageBackfillBatch(canceled, p.admin, "audit_registry_v1", 1); !errors.Is(err, context.Canceled) {
		t.Fatal("audit copy ignored cancellation", err)
	}
	for {
		done, err := storageBackfillBatch(ctx, p.admin, "audit_registry_v1", 1)
		if err != nil {
			t.Fatal(err)
		}
		if done {
			break
		}
	}
	if done, err := storageBackfillBatch(ctx, p.admin, "audit_outbox_time_v1", 1); err != nil || done {
		t.Fatal("audit outbox copy did not keep its checkpoint", done, err)
	}
	if err := resumeStorageBackfills(ctx, p.admin); err != nil {
		t.Fatal(err)
	}
	var linked, missing int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM privacy_audit_outbox WHERE audit_occurred_at IS NOT NULL),(SELECT count(*) FROM storage_backfills WHERE NOT completed)`).Scan(&linked, &missing); err != nil || linked != 3 || missing != 0 {
		t.Fatal("audit copy lost zero identity or outbox timestamps", linked, missing, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE audit_registry SET occurred_at=occurred_at+interval '1 second' WHERE id='00000000-0000-0000-0000-000000000000'; UPDATE storage_backfills SET completed=false,cursor_set=false WHERE task='audit_registry_v1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := storageBackfillBatch(ctx, p.admin, "audit_registry_v1", 1); err == nil {
		t.Fatal("audit migration overwrote a conflicting global identity")
	}
}
