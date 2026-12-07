package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestReadmodelWorkerPrivateAccountsExpiryIsBoundedAuditedAndIndependent(t *testing.T) {
	p, pool := newPrivateReadmodelAccountsFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(time.Hour).Add(-8 * 24 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seedPresenceReadmodel(t, p, at, 1, "synthetic-expiry.example.invalid", "observed", "presence")
	if _, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO readmodel_presence_account_buckets VALUES($1,$2,$3,90,clock_timestamp(),'infinity') ON CONFLICT(organization_id,device_id,bucket_start) DO UPDATE SET identity_days=90,valid_until='infinity'`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO readmodel_presence_account_day_buckets VALUES($1,$2,$3,90,clock_timestamp(),'infinity') ON CONFLICT(organization_id,device_id,bucket_start) DO UPDATE SET identity_days=90,valid_until='infinity'`, p.org, p.device, at.Truncate(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"readmodel_presence_account_hours", "readmodel_presence_account_days"} {
		bucket := at
		if table == "readmodel_presence_account_days" {
			bucket = at.Truncate(24 * time.Hour)
		}
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.`+table+` SELECT $1,$2,$3,'synthetic-expiry.example.invalid','synthetic-expired-'||n,$4 FROM generate_series(1,5001)n`, p.org, p.device, bucket, at); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, `UPDATE privacy_settings SET configuration='{"identity_link_days":7}' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_account_gc_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN IF NEW.details ? 'readmodel_identity_keys' THEN RAISE EXCEPTION 'synthetic account audit failure'; END IF; RETURN NEW; END $f$;
 CREATE TRIGGER synthetic_account_gc_audit_failure BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.synthetic_account_gc_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.a.purgeReadmodelIdentityKeyBatch(ctx, p.org); err == nil {
		t.Fatal("private expiry committed without audit")
	}
	var remaining int
	count := func(want int) {
		t.Helper()
		if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM readmodel_presence_account_hours)+(SELECT count(*) FROM readmodel_presence_account_days)`).Scan(&remaining); err != nil || remaining != want {
			t.Fatal("private expiry changed its root bound or rollback", remaining, want, err)
		}
	}
	count(10002)
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER synthetic_account_gc_audit_failure ON public.audit; DROP FUNCTION public.synthetic_account_gc_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	connection, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(ctx)
	holder, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback(ctx)
	if _, err = holder.Exec(ctx, `SELECT 1 FROM readmodel_presence_account_hours WHERE organization_id=$1 AND user_key='synthetic-expired-1' FOR UPDATE`, p.org); err != nil {
		t.Fatal(err)
	}
	for _, wantRemaining := range []int{5002, 2} {
		if roots, err := p.a.purgeReadmodelIdentityKeyBatch(ctx, p.org); err != nil || roots != 5000 {
			t.Fatal("private expiry blocked on a busy key or exceeded one commit", roots, err)
		}
		count(wantRemaining)
	}
	_ = holder.Rollback(ctx)
	if roots, err := p.a.purgeReadmodelIdentityKeyBatch(ctx, p.org); err != nil || roots != 2 {
		t.Fatal(roots, err)
	}
	count(0)
	var audited, source, receipts int
	if err := p.admin.QueryRow(ctx, `SELECT coalesce((SELECT sum((details->>'readmodel_identity_keys')::int) FROM audit WHERE organization_id=$1 AND details ? 'readmodel_identity_keys'),0),
 (SELECT count(*) FROM shadow_events WHERE organization_id=$1 AND id='d6000000-0000-4000-8000-000000000001'),
 (SELECT count(*) FROM event_registry WHERE organization_id=$1 AND event_id='d6000000-0000-4000-8000-000000000001')`, p.org).Scan(&audited, &source, &receipts); err != nil || audited != 10002 || source != 1 || receipts != 1 {
		t.Fatal("private expiry changed source/replay protection or lost audit", audited, source, receipts, err)
	}
}

func TestReadmodelWorkerPrivateAccountsSubjectErasureKeepsSharedKeyFacts(t *testing.T) {
	p, pool := newPrivateReadmodelAccountsFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	day := at.Truncate(24 * time.Hour)
	host := "synthetic-erasure.example.invalid"
	seedPresenceReadmodel(t, p, at, 1, host, "observed", "presence")
	seedPresenceReadmodel(t, p, at.Add(time.Minute), 2, host, "observed", "presence")
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	subject, err := p.a.associateIdentity(ctx, tx, p.org, "synthetic-erasure-subject", "erase@example.test", "Synthetic erasure identity")
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE shadow_events SET user_key='synthetic-shared-key',collaborator_id=CASE WHEN id='d6000000-0000-4000-8000-000000000001' THEN $2::uuid ELSE NULL END WHERE organization_id=$1 AND provider=$3`, p.org, subject, host); err != nil {
		t.Fatal(err)
	}
	if result, err := presenceBackfillBatch(ctx, pool, p.org, day, 500); err != nil || !result.Completed {
		t.Fatal(result, err)
	}
	if _, err = processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil {
		t.Fatal(err)
	}
	publish, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer publish.Rollback(ctx)
	if _, err = publish.Exec(ctx, `SELECT public.rebuild_presence_account_hours($1,$2,$3,90)`, p.org, []string{p.device}, []time.Time{at}); err != nil {
		t.Fatal(err)
	}
	if _, err = publish.Exec(ctx, `SELECT public.rebuild_presence_account_days($1,$2,$3,90)`, p.org, []string{p.device}, day); err != nil {
		t.Fatal(err)
	}
	if err = publish.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for _, commit := range []bool{false, true} {
		tx, err = tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		if removed, err := eraseSubjectFactsWithReadmodels(ctx, tx, p.org, subject); err != nil || removed != 1 {
			t.Fatal(removed, err)
		}
		if commit {
			err = tx.Commit(ctx)
		} else {
			err = tx.Rollback(ctx)
		}
		if err != nil {
			t.Fatal(err)
		}
		var source, keys int
		wantSource, wantKeys := 2, 2
		if commit {
			wantSource, wantKeys = 1, 0
		}
		if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM shadow_events WHERE organization_id=$1 AND provider=$2),
 (SELECT count(*) FROM readmodel_presence_account_hours)+(SELECT count(*) FROM readmodel_presence_account_days)`, p.org, host).Scan(&source, &keys); err != nil || source != wantSource || keys != wantKeys {
			t.Fatal("subject erasure left private keys or deleted shared-key source", source, keys, err)
		}
	}
	read, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback(ctx)
	if err = setIdentityRetentionContext(ctx, read, 90, time.Now()); err != nil {
		t.Fatal(err)
	}
	var visits, accounts int
	if err = read.QueryRow(ctx, `SELECT visits,accounts FROM public.read_presence_platforms($1,$2,$3,90,1,$4) WHERE provider=$5`, p.org, at, at.Add(time.Hour), []string{}, host).Scan(&visits, &accounts); err != nil || visits != 1 || accounts != 1 {
		t.Fatal("dirty fallback lost a retained source sharing the erased key", visits, accounts, err)
	}
}
