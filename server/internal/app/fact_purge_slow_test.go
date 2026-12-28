package app

import (
	"context"
	"testing"
	"time"
)

// A batch that cannot finish within the statement timeout must shrink until
// every expired row is gone, and must leave retained rows alone.
func TestFactPurgeShrinksBatchesThatTimeOut(t *testing.T) {
	f, subject, device := privacyFixture(t)
	ctx := context.Background()
	old := time.Now().UTC().AddDate(0, 0, -20)
	prepareFixtureFactDay(t, f.admin, old)
	insert := `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,labels,sensitivity)
 SELECT $1,$2,gen_random_uuid(),$3,'prompt','synthetic.example.invalid','synthetic','browser','observed',1,1,'[]','normal' FROM generate_series(1,$4::int)`
	if _, err := f.admin.Exec(ctx, insert, f.org, device, old, 1500); err != nil {
		t.Fatal(err)
	}
	addThreadEvent(t, f, subject, device, threadEvent{time.Now().UTC().Add(-time.Hour), "prompt", "kept", "", "observed", ""})
	var before, kept int
	if _, err := f.admin.Exec(ctx, "UPDATE settings SET retention_days=10 WHERE organization_id=$1", f.org); err != nil {
		t.Fatal(err)
	}
	recent := "SELECT count(*) FROM shadow_events WHERE organization_id=$1 AND occurred_at>now()-interval '10 days'"
	if err := f.admin.QueryRow(ctx, recent, f.org).Scan(&before); err != nil || before == 0 {
		t.Fatal("fixture has no retained row", before, err)
	}
	// 5 ms per row: 1500 rows need over 7 s, beyond the 5 s statement timeout.
	if _, err := f.admin.Exec(ctx, `CREATE FUNCTION public.slow_purge_fixture() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.005); RETURN OLD; END $$;
 CREATE TRIGGER slow_purge_fixture BEFORE DELETE ON shadow_events FOR EACH ROW EXECUTE FUNCTION public.slow_purge_fixture()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := f.admin.Exec(ctx, "DROP TRIGGER slow_purge_fixture ON shadow_events; DROP FUNCTION public.slow_purge_fixture()"); err != nil {
			t.Error(err)
		}
	})
	if _, err := f.a.purgeFactBatch(ctx, f.org, "shadow_events"); err == nil {
		t.Fatal("the fixture is not slow enough to prove anything")
	}
	if err := f.a.purgeExpiredFactBatches(ctx, f.org); err != nil {
		t.Fatal("a slow batch stopped the purge", err)
	}
	var expired int
	if err := f.admin.QueryRow(ctx, "SELECT count(*) FROM shadow_events WHERE organization_id=$1 AND occurred_at<now()-interval '10 days'", f.org).Scan(&expired); err != nil || expired != 0 {
		t.Fatal("expired rows remain", expired, err)
	}
	if err := f.admin.QueryRow(ctx, recent, f.org).Scan(&kept); err != nil || kept != before {
		t.Fatal("the purge removed retained rows", kept, before, err)
	}
}
