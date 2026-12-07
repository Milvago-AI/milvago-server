package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const discoveryAdmissionFixtureInsert = `INSERT INTO public.discovery_events
 (organization_id,device_id,id,scope,entity_id,kind,application_id,occurred_at)
 VALUES($1,$2,$3,'endpoint','synthetic_entity','identified','synthetic_app',$4)`

func TestHistoricalDiscoveryAdmissionPreservesLegacyPagesAndStampsTopLevelXID(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	day := historicalUTCDay(time.Now()).Add(-24 * time.Hour)
	leaf := "milvago_storage.discovery_events_d" + day.Format("20060102")
	legacy, late, following := historicalTestID(1201), historicalTestID(1202), historicalTestID(1203)
	if _, err := p.admin.Exec(ctx, discoveryAdmissionFixtureInsert, p.org, p.device, legacy, day); err != nil {
		t.Fatal(err)
	}
	var oldFile uint32
	if err := p.admin.QueryRow(ctx, `SELECT pg_relation_filenode(to_regclass($1))`, leaf).Scan(&oldFile); err != nil || oldFile == 0 {
		t.Fatal("invalid native fixture leaf", oldFile, err)
	}
	for range 2 {
		if err := initializeHistoricalDiscoveryAdmission(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
			t.Fatal("migration could not initialize or resume", err)
		}
	}
	var newFile uint32
	var legacyXID string
	if err := p.admin.QueryRow(ctx, `SELECT pg_relation_filenode(to_regclass($4)),admitted_xid::text
 FROM public.discovery_events WHERE organization_id=$1 AND id=$2 AND occurred_at=$3`, p.org, legacy, day, leaf).Scan(&newFile, &legacyXID); err != nil || newFile != oldFile || legacyXID != "3" {
		t.Fatal("constant legacy provenance rewrote or changed old data", oldFile, newFile, legacyXID, err)
	}
	writer, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(writer)
	var top, stored, physical string
	if err = writer.QueryRow(ctx, `SELECT pg_current_xact_id()::text`).Scan(&top); err != nil {
		t.Fatal(err)
	}
	sub, err := writer.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(sub)
	if err = sub.QueryRow(ctx, `INSERT INTO public.discovery_events
 (organization_id,device_id,id,scope,entity_id,kind,application_id,occurred_at,admitted_xid)
 VALUES($1,$2,$3,'endpoint','synthetic_entity','identified','synthetic_app',$4,'3')
 RETURNING admitted_xid::text`, p.org, p.device, late, day).Scan(&stored); err != nil || stored != top {
		t.Fatal("supplied XID replaced top-level admission", err, stored, top)
	}
	if err = sub.QueryRow(ctx, `SELECT xmin::text FROM public.discovery_events WHERE organization_id=$1 AND id=$2 AND occurred_at=$3`,
		p.org, late, day).Scan(&physical); err != nil || physical == stored {
		t.Fatal("fixture did not exercise a distinct subtransaction XID", err, stored, physical)
	}
	if err = sub.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var snapshot string
	if err = p.admin.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	if err = writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, discoveryAdmissionFixtureInsert, p.org, p.device, following, day); err != nil {
		t.Fatal(err)
	}
	var seen int
	var visibleLegacy, lateVisible bool
	if err = p.admin.QueryRow(ctx, `SELECT count(*),bool_or(id=$4 AND pg_visible_in_snapshot(admitted_xid,$3::pg_snapshot)),
 bool_or(id<>$4 AND pg_visible_in_snapshot(admitted_xid,$3::pg_snapshot))
 FROM public.discovery_events WHERE organization_id=$1 AND occurred_at=$2`, p.org, day, snapshot, legacy).Scan(&seen, &visibleLegacy, &lateVisible); err != nil || seen != 3 || !visibleLegacy || lateVisible {
		t.Fatal("captured discovery admission admitted a delayed write or lost the legacy row", seen, visibleLegacy, lateVisible, err)
	}
	mutation, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(mutation)
	_, err = mutation.Exec(ctx, `UPDATE public.discovery_events SET admitted_xid='3' WHERE organization_id=$1 AND id=$2 AND occurred_at=$3`, p.org, late, day)
	var pgerr *pgconn.PgError
	if !errors.As(err, &pgerr) || pgerr.Code != "22023" {
		t.Fatal("runtime altered an accepted XID", err)
	}
}

func TestHistoricalDiscoveryAdmissionRefusesDriftAndProtectsNewCalendarLeaves(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	role := p.a.config.RuntimeRole
	if err := initializeHistoricalDiscoveryAdmission(ctx, p.admin, role); err != nil {
		t.Fatal(err)
	}
	if err := initializeHistoricalDiscoveryAdmission(ctx, p.a.db, role); err == nil {
		t.Fatal("API installed an admission trigger")
	}
	// Create a new retained partition after admission was installed.
	day := historicalUTCDay(time.Now()).Add(-72 * time.Hour)
	if err := prepareTemporalDay(ctx, p.admin, day); err != nil {
		t.Fatal(err)
	}
	leaf := pgx.Identifier{"milvago_storage", "discovery_events_d" + day.Format("20060102")}.Sanitize()
	if err := initializeHistoricalDiscoveryAdmission(ctx, p.admin, role); err != nil {
		t.Fatal("new leaf did not inherit protected admission", err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE `+leaf+` DISABLE TRIGGER register_discovery_event_admission`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := initializeHistoricalDiscoveryAdmission(ctx, p.admin, role); err != errHistoricalArtifactEvidence {
			t.Fatal("weakened leaf was accepted or repaired", err)
		}
	}
	if _, err := p.admin.Exec(ctx, discoveryAdmissionFixtureInsert, p.org, p.device, historicalTestID(1211), day); err == nil {
		t.Fatal("disabled hook allowed a fallback admission")
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE `+leaf+` ENABLE TRIGGER register_discovery_event_admission`); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var stamp string
	if err = tx.QueryRow(ctx, discoveryAdmissionFixtureInsert+` RETURNING admitted_xid::text`, p.org, p.device, historicalTestID(1211), day).Scan(&stamp); err != nil || stamp == "3" || stamp == "" {
		t.Fatal("new leaf did not stamp runtime admission", stamp, err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestHistoricalDiscoveryAdmissionNeverChangesAnIncompleteConversion(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE milvago_storage.temporal_backfills SET complete=false WHERE relation='discovery_events'`); err != nil {
		t.Fatal(err)
	}
	if err := initializeHistoricalDiscoveryAdmission(ctx, p.admin, p.a.config.RuntimeRole); err != errHistoricalArtifactEvidence {
		t.Fatal("incomplete copy accepted discovery admission", err)
	}
	var changed bool
	if err := p.admin.QueryRow(ctx, `SELECT to_regprocedure('public.register_discovery_event_admission()') IS NOT NULL
 OR EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='public.discovery_events'::regclass AND attname='admitted_xid' AND NOT attisdropped)`).Scan(&changed); err != nil || changed {
		t.Fatal("incomplete conversion was modified", changed, err)
	}
}
