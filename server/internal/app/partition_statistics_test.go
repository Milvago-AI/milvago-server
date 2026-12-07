package app

import (
	"context"
	"testing"
)

func TestPartitionStatisticsRefreshesParentAndLeafWithBoundedScope(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `INSERT INTO discovery_events(organization_id,device_id,scope,entity_id,kind)
 SELECT $1,$2,'endpoint','host/'||n,'identified' FROM generate_series(1,1000)n`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM milvago_storage.temporal_statistics`); err != nil {
		t.Fatal(err)
	}
	tag, err := p.admin.Exec(ctx, `WITH other_parents AS (SELECT unnest(ARRAY['public.shadow_events'::regclass,'public.shadow_content'::regclass,'public.detector_health'::regclass,'public.detector_candidate_observations'::regclass,'public.events'::regclass,'public.audit'::regclass,'public.dlp_decisions'::regclass]) AS id)
 INSERT INTO milvago_storage.temporal_statistics(table_oid) SELECT c.oid FROM pg_class c WHERE c.oid IN (SELECT id FROM other_parents) OR EXISTS(SELECT 1 FROM pg_inherits i WHERE i.inhrelid=c.oid AND i.inhparent IN (SELECT id FROM other_parents))`)
	if err != nil {
		t.Fatal(err)
	}
	baseline := int(tag.RowsAffected())
	if err := refreshTemporalStatistics(ctx, p.admin); err != nil {
		t.Fatal(err)
	}
	var estimated float64
	var recorded int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT reltuples FROM pg_class WHERE oid='public.discovery_events'::regclass),(SELECT count(*) FROM milvago_storage.temporal_statistics)`).Scan(&estimated, &recorded); err != nil || estimated != 1000 || recorded != baseline+2 {
		t.Fatal("parent or leaf statistics remained absent", estimated, recorded, err)
	}
	if err := analyzeTemporalRelation(ctx, p.admin, "public", "users"); err == nil {
		t.Fatal("statistics task accepted a relation outside its closed scope")
	}
	if err := refreshTemporalStatistics(ctx, p.a.db); err == nil {
		t.Fatal("runtime principal gained statistics maintenance privileges")
	}
}
