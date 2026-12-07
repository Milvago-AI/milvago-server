package app

import (
	"context"
	"testing"
)

func TestIngestionBatchPipelinePresenceFailureRollsBackFactsAndContent(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	if _, err := x.f.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_refuse_presence_update() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN RAISE EXCEPTION 'synthetic final presence failure'; END $$;
 CREATE TRIGGER synthetic_refuse_presence_update BEFORE UPDATE OF last_seen ON public.devices
 FOR EACH ROW EXECUTE FUNCTION public.synthetic_refuse_presence_update()`); err != nil {
		t.Fatal(err)
	}
	x.call(t, x.events, 500)
	var facts, receipts, content int
	if err := x.f.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM shadow_events WHERE organization_id=$1 AND device_id=$2),
 (SELECT count(*) FROM event_registry WHERE organization_id=$1 AND device_id=$2),
 (SELECT count(*) FROM shadow_content WHERE organization_id=$1 AND device_id=$2)`, x.f.org, x.device).Scan(&facts, &receipts, &content); err != nil || facts != 0 || receipts != 0 || content != 0 {
		t.Fatal("final presence failure partially committed the ingestion pipeline", facts, receipts, content, err)
	}
}
