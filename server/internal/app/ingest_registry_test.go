package app

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestIngestRegistryHealthReceiptSurvivesPurgeWithoutRecount(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	b := DetectorBatch{ID: "00000000-0000-0000-0000-000000000000", Tool: "chrome", Start: time.Now().UTC().Add(-time.Hour), End: time.Now().UTC(), Candidates: []CandidateCounter{{Domain: "synthetic-receipt.invalid", Count: 2}}}
	call := func(b DetectorBatch) (bool, error) {
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			return false, err
		}
		defer tx.Rollback(ctx)
		inserted, err := persistDetectorHealthBatch(ctx, tx, p.org, p.device, b)
		if err != nil {
			return false, err
		}
		if inserted {
			if err = persistDetectorCandidates(ctx, tx, p.org, b); err != nil {
				return false, err
			}
		}
		return inserted, tx.Commit(ctx)
	}
	if inserted, err := call(b); err != nil || !inserted {
		t.Fatal("first health report was not committed", inserted, err)
	}
	if inserted, err := call(b); err != nil || inserted {
		t.Fatal("replay rewrote a health report", inserted, err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `UPDATE detector_health SET payload=jsonb_set(payload,'{tool}','"modified"') WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, b.ID)
	tx.Rollback(ctx)
	var immutable *pgconn.PgError
	if !errors.As(err, &immutable) || immutable.Code != "22023" {
		t.Fatal("runtime rewrote acknowledged health payload", err)
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM detector_health WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, b.ID); err != nil {
		t.Fatal(err)
	}
	if inserted, err := call(b); err != nil || inserted {
		t.Fatal("purged health report was resurrected", inserted, err)
	}
	changed := b
	changed.Candidates = []CandidateCounter{{Domain: "synthetic-receipt.invalid", Count: 9}}
	if _, err := call(changed); err == nil {
		t.Fatal("reused health identity accepted a changed payload after purge")
	}
	var facts, projection, receipts int
	var count int64
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM detector_health WHERE id=$1),(SELECT count(*) FROM detector_candidate_observations WHERE report_id=$1),(SELECT count(*) FROM ingest_registry WHERE family='health' AND fact_id=$1),(SELECT count FROM candidate_domains WHERE domain='synthetic-receipt.invalid')`, b.ID).Scan(&facts, &projection, &receipts, &count); err != nil || facts != 0 || projection != 0 || receipts != 1 || count != 2 {
		t.Fatal("replay recreated source/projection or recounted candidates", facts, projection, receipts, count, err)
	}
	raw, _ := json.Marshal(b)
	other, err := tenantTx(ctx, p.a.db, "70000000-0000-4000-8000-000000000099")
	if err != nil {
		t.Fatal(err)
	}
	var identical bool
	err = other.QueryRow(ctx, `SELECT public.identical_health_receipt($1,$2,$3,$4::jsonb)`, p.org, p.device, b.ID, raw).Scan(&identical)
	other.Rollback(ctx)
	if err != nil || identical {
		t.Fatal("health receipt crossed tenant boundary", identical, err)
	}
	var writable, callable bool
	if err = p.a.db.QueryRow(ctx, `SELECT has_table_privilege(current_user,'public.ingest_registry','SELECT,INSERT,UPDATE,DELETE'),has_function_privilege(current_user,'public.register_retained_ingest()','EXECUTE')`).Scan(&writable, &callable); err != nil || writable || callable {
		t.Fatal("runtime bypasses receipt boundary", writable, callable, err)
	}
}

func TestIngestRegistryLegacyReplayAndRollback(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	id := "70000000-0000-4000-8000-000000000001"
	at := time.Now().UTC().Truncate(time.Microsecond)
	insert := `INSERT INTO events(organization_id,device_id,id,occurred_at,provider,action,source,characters,labels) VALUES($1,$2,$3,$4,'synthetic.provider','observed','browser',0,'[]') ON CONFLICT DO NOTHING`
	for _, offset := range []time.Duration{0, time.Hour} {
		tag, err := p.admin.Exec(ctx, insert, p.org, p.device, id, at.Add(offset))
		want := int64(1)
		if offset != 0 {
			want = 0
		}
		if err != nil || tag.RowsAffected() != want {
			t.Fatal("legacy identity depends on replay timestamp", tag, err)
		}
	}
	if _, err := p.admin.Exec(ctx, `UPDATE events SET labels='["synthetic"]' WHERE id=$1`, id); err != nil {
		t.Fatal("metadata repair changed legacy identity", err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE events SET occurred_at=occurred_at+interval '1 second' WHERE id=$1`, id); err == nil {
		t.Fatal("legacy event time was mutable")
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM events WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if tag, err := p.admin.Exec(ctx, insert, p.org, p.device, id, at); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("legacy replay resurrected a purged fact", tag, err)
	}
	aborted := "70000000-0000-4000-8000-000000000002"
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, insert, p.org, p.device, aborted, at); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	tx.Rollback(ctx)
	var reserved bool
	if err = p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ingest_registry WHERE family='legacy' AND fact_id=$1)`, aborted).Scan(&reserved); err != nil || reserved {
		t.Fatal("rolled-back fact retained its receipt", reserved, err)
	}
}

func TestIngestRegistryBackfillResumesAndRejectsConflict(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `ALTER TABLE detector_health DISABLE TRIGGER register_retained_ingest;
INSERT INTO detector_health(organization_id,device_id,id,payload) SELECT organization_id,device_id,lpad(n::text,32,'0')::uuid,jsonb_build_object('synthetic',n) FROM shadow_events CROSS JOIN generate_series(0,2)n LIMIT 3;
ALTER TABLE detector_health ENABLE TRIGGER register_retained_ingest;
UPDATE storage_backfills SET completed=false,cursor_set=false,organization_id='00000000-0000-0000-0000-000000000000',device_id='00000000-0000-0000-0000-000000000000',report_id='00000000-0000-0000-0000-000000000000' WHERE task='health_registry_v1'`); err != nil {
		t.Fatal(err)
	}
	if done, err := storageBackfillBatch(ctx, p.admin, "health_registry_v1", 1); err != nil || done {
		t.Fatal("first receipt checkpoint was not resumable", done, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := storageBackfillBatch(canceled, p.admin, "health_registry_v1", 1); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled receipt copy did not stop", err)
	}
	if err := resumeStorageBackfills(ctx, p.admin); err != nil {
		t.Fatal(err)
	}
	var receipts int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM ingest_registry WHERE family='health'`).Scan(&receipts); err != nil || receipts != 3 {
		t.Fatal("receipt copy lost zero or duplicated rows", receipts, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE ingest_registry SET fingerprint=sha256('conflict'::bytea) WHERE family='health'; UPDATE storage_backfills SET completed=false,cursor_set=false WHERE task='health_registry_v1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := storageBackfillBatch(ctx, p.admin, "health_registry_v1", 1); err == nil {
		t.Fatal("receipt migration overwrote conflicting admitted history")
	}
}

func TestIngestRegistryAdmissionUsesTopLevelXIDAndPreservesReceiptThroughPurge(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Microsecond)
	healthID := "70000000-0000-4000-8000-000000000301"
	legacyID := "70000000-0000-4000-8000-000000000302"
	health := `INSERT INTO public.detector_health(organization_id,device_id,id,received_at,payload) VALUES($1,$2,$3,$4,'{"synthetic":1}') ON CONFLICT DO NOTHING`
	legacy := `INSERT INTO public.events(organization_id,device_id,id,occurred_at,provider,action,source,characters,labels) VALUES($1,$2,$3,$4,'synthetic.provider','observed','browser',0,'[]') ON CONFLICT DO NOTHING`
	outer, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(outer)
	var top string
	if err = outer.QueryRow(ctx, `SELECT pg_current_xact_id()::text`).Scan(&top); err != nil {
		t.Fatal(err)
	}
	nested, err := outer.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = nested.Exec(ctx, health, p.org, p.device, healthID, at); err != nil {
		t.Fatal(err)
	}
	if _, err = nested.Exec(ctx, legacy, p.org, p.device, legacyID, at); err != nil {
		t.Fatal(err)
	}
	var correct bool
	if err = nested.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(r.admitted_xid=$4::xid8) AND
 (SELECT xmin::text<>$4::text FROM public.detector_health WHERE organization_id=$1 AND device_id=$2 AND id=$3)
 FROM public.ingest_registry r WHERE r.organization_id=$1 AND r.device_id=$2 AND r.fact_id IN($3::uuid,$5::uuid)`, p.org, p.device, healthID, top, legacyID).Scan(&correct); err != nil || !correct {
		t.Fatal("receipt stored a subtransaction XID instead of the top-level admission", correct, err)
	}
	if err = nested.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var snapshot string
	if err = p.a.db.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	if err = outer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(NOT pg_visible_in_snapshot(admitted_xid,$4::pg_snapshot))
 AND bool_and(pg_visible_in_snapshot(admitted_xid,pg_current_snapshot())) FROM public.ingest_registry
 WHERE organization_id=$1 AND device_id=$2 AND fact_id IN($3::uuid,$5::uuid)`, p.org, p.device, healthID, snapshot, legacyID).Scan(&correct); err != nil || !correct {
		t.Fatal("late Go ingestion became visible in an earlier admission fence", correct, err)
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.detector_health WHERE organization_id=$1 AND device_id=$2 AND id=$3;
 DELETE FROM public.events WHERE organization_id=$1 AND device_id=$2 AND id=$4`, pgx.QueryExecModeSimpleProtocol, p.org, p.device, healthID, legacyID); err != nil {
		t.Fatal(err)
	}
	for _, source := range []struct{ sql, id string }{{health, healthID}, {legacy, legacyID}} {
		tag, err := p.admin.Exec(ctx, source.sql, p.org, p.device, source.id, at)
		if err != nil || tag.RowsAffected() != 0 {
			t.Fatal("purged fact was resurrected", tag, err)
		}
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(admitted_xid=$4::xid8) FROM public.ingest_registry
 WHERE organization_id=$1 AND device_id=$2 AND fact_id IN($3::uuid,$5::uuid)`, p.org, p.device, healthID, top, legacyID).Scan(&correct); err != nil || !correct {
		t.Fatal("replay replaced first admission provenance", correct, err)
	}
}

func TestIngestRegistryAdmissionUpgradeKeepsExistingLeafFilesAndNewXIDs(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Microsecond)
	id := "70000000-0000-4000-8000-000000000310"
	insert := `INSERT INTO public.events(organization_id,device_id,id,occurred_at,provider,action,source,characters,labels) VALUES($1,$2,$3,$4,'synthetic.provider','observed','browser',0,'[]') ON CONFLICT DO NOTHING`
	if _, err := p.admin.Exec(ctx, insert, p.org, p.device, id, at); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.ingest_registry DROP COLUMN admitted_xid`); err != nil {
		t.Fatal(err)
	}
	files := `SELECT string_agg(c.oid::text||':'||c.relfilenode::text,',' ORDER BY c.oid) FROM pg_class c JOIN pg_inherits i ON i.inhrelid=c.oid WHERE i.inhparent='public.ingest_registry'::regclass`
	var before, after string
	if err := p.admin.QueryRow(ctx, files).Scan(&before); err != nil {
		t.Fatal(err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeIngestRegistry(ctx, tx, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = p.admin.QueryRow(ctx, files).Scan(&after); err != nil || before != after {
		t.Fatal("admission upgrade rewrote the16 historical receipt leaves", err)
	}
	var correct bool
	if err = p.admin.QueryRow(ctx, `SELECT admitted_xid='3'::xid8 FROM public.ingest_registry WHERE family='legacy' AND organization_id=$1 AND device_id=$2 AND fact_id=$3`, p.org, p.device, id).Scan(&correct); err != nil || !correct {
		t.Fatal("old committed receipt was not universally visible", correct, err)
	}
	newID := "70000000-0000-4000-8000-000000000311"
	if _, err = p.admin.Exec(ctx, insert, p.org, p.device, newID, at); err != nil {
		t.Fatal(err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT admitted_xid>'3'::xid8 FROM public.ingest_registry WHERE family='legacy' AND organization_id=$1 AND device_id=$2 AND fact_id=$3`, p.org, p.device, newID).Scan(&correct); err != nil || !correct {
		t.Fatal("new receipt inherited the migration sentinel", correct, err)
	}
}
