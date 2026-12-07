package app

import (
	"context"
	"testing"
	"time"
)

func TestErasedEventMarkerPurgeCommitsBoundedBatchesAndKeepsLiveMarkers(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	if _, err := x.f.admin.Exec(ctx, `INSERT INTO shadow_erased_events(organization_id,device_id,event_id,expires_at)
 SELECT $1,$2,('d7300000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,
 CASE WHEN n=5002 THEN clock_timestamp()+interval '1 day' ELSE clock_timestamp()-interval '1 day' END
 FROM generate_series(1,5002) input(n)`, x.f.org, x.device); err != nil {
		t.Fatal(err)
	}
	removed, err := x.f.a.purgeErasedEventBatch(ctx, x.f.org)
	if err != nil || removed != 5000 {
		t.Fatal("marker expiration did not respect its committed batch bound", removed, err)
	}
	var remaining, expired int
	if err = x.f.admin.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE expires_at<statement_timestamp()) FROM shadow_erased_events WHERE organization_id=$1`, x.f.org).Scan(&remaining, &expired); err != nil || remaining != 2 || expired != 1 {
		t.Fatal("marker batch did not commit or removed an unexpired marker", remaining, expired, err)
	}
	admission, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	tx, err := tenantTx(admission, x.f.a.db, x.f.org)
	if err != nil {
		t.Fatal(err)
	}
	if err = sharedBarrier(admission, tx, x.f.org, true); err != nil {
		rollbackReadmodelWork(tx)
		t.Fatal("completed marker batch retained its admission barrier", err)
	}
	rollbackReadmodelWork(tx)
	if err = x.f.a.purgeErasedEvents(ctx, x.f.org); err != nil {
		t.Fatal(err)
	}
	if err = x.f.admin.QueryRow(ctx, `SELECT count(*) FROM shadow_erased_events WHERE organization_id=$1`, x.f.org).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatal("resumed purge retained an expired marker or deleted the live marker", remaining, err)
	}
}

func TestErasedEventMarkerPurgeFailureAndCancellationKeepReplayProtection(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	if _, err := x.f.admin.Exec(ctx, `INSERT INTO shadow_erased_events(organization_id,device_id,event_id,expires_at)
 VALUES($1,$2,'d7400000-0000-4000-8000-000000000001',clock_timestamp()-interval '1 day');
`, x.f.org, x.device); err != nil {
		t.Fatal(err)
	}
	if _, err := x.f.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_refuse_marker_purge() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN RAISE EXCEPTION 'synthetic marker purge failure'; END $f$;
 CREATE TRIGGER synthetic_refuse_marker_purge BEFORE DELETE ON shadow_erased_events FOR EACH ROW EXECUTE FUNCTION public.synthetic_refuse_marker_purge()`); err != nil {
		t.Fatal(err)
	}
	if removed, err := x.f.a.purgeErasedEventBatch(ctx, x.f.org); err == nil || removed != 0 {
		t.Fatal("failed marker purge reported committed progress", removed, err)
	}
	if _, err := x.f.admin.Exec(ctx, `DROP TRIGGER synthetic_refuse_marker_purge ON shadow_erased_events; DROP FUNCTION public.synthetic_refuse_marker_purge()`); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if removed, err := x.f.a.purgeErasedEventBatch(cancelled, x.f.org); err == nil || removed != 0 {
		t.Fatal("cancelled purge changed replay markers", removed, err)
	}
	var remaining int
	if err := x.f.admin.QueryRow(ctx, `SELECT count(*) FROM shadow_erased_events WHERE organization_id=$1`, x.f.org).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatal("failed/cancelled purge discarded a replay marker", remaining, err)
	}
	if removed, err := x.f.a.purgeErasedEventBatch(ctx, x.f.org); err != nil || removed != 1 {
		t.Fatal("marker cleanup could not resume after failure", removed, err)
	}
}
