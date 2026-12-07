package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestProductionSourceIndexBatchRejectsInvalidLimitBeforeConnecting(t *testing.T) {
	for _, limit := range []int{-1, 0, productionSourceIndexLeafBatch + 1, 1000000} {
		if pass, err := prepareReadmodelSourceIndexBatchLimit(context.Background(), nil, "health_device", limit); err == nil || pass != (conversationIndexPass{}) {
			t.Fatal("invalid batch reached a database connection", limit, pass, err)
		}
	}
}

func TestProductionSourceIndexBatchBoundsProgressAndResumesRenamedAttachments(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	day := time.Now().UTC().Truncate(24 * time.Hour)
	for offset := 8; offset < 44; offset++ {
		if err := prepareFactStorageDay(ctx, p.admin, "detector_health", day.AddDate(0, 0, offset)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, `DROP INDEX public.detector_health_device_received`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP INDEX IF EXISTS public.detector_health_device_received`); err != nil {
			t.Error(err)
		}
	})
	if pass, err := prepareProductionReadmodelSourceIndexBatch(ctx, p.a.db, "health_device"); err == nil || pass != (conversationIndexPass{}) {
		t.Fatal("runtime prepared source indexes", pass, err)
	}
	count := func() int {
		t.Helper()
		var n int
		if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_inherits WHERE inhparent=to_regclass('public.detector_health_device_received')`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	pass, err := prepareProductionReadmodelSourceIndexBatch(ctx, p.admin, "health_device")
	if err != nil || !pass.Built || !pass.Attached || pass.Ready || pass.Waiting || pass.Repaired || count() != productionSourceIndexLeafBatch {
		t.Fatal("production batch lost its bounded progress", pass, count(), err)
	}
	var schema, name string
	if err := p.admin.QueryRow(ctx, `SELECT n.nspname,c.relname FROM pg_inherits h JOIN pg_class c ON c.oid=h.inhrelid
 JOIN pg_namespace n ON n.oid=c.relnamespace WHERE h.inhparent='public.detector_health_device_received'::regclass ORDER BY c.relname LIMIT 1`).Scan(&schema, &name); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER INDEX `+pgx.Identifier{schema, name}.Sanitize()+` RENAME TO fixture_renamed_health_index`); err != nil {
		t.Fatal(err)
	}
	pass, err = prepareProductionReadmodelSourceIndexBatch(ctx, p.admin, "health_device")
	var leaves int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_inherits WHERE inhparent='public.detector_health'::regclass`).Scan(&leaves); err != nil {
		t.Fatal(err)
	}
	if err != nil || !pass.Built || !pass.Attached || pass.Ready || count() != leaves || leaves <= productionSourceIndexLeafBatch || leaves > 2*productionSourceIndexLeafBatch {
		t.Fatal("production batch did not resume its remaining leaves", pass, count(), leaves, err)
	}
	pass, err = prepareProductionReadmodelSourceIndexBatch(ctx, p.admin, "health_device")
	if err != nil || !pass.Ready || pass.Built || pass.Attached || pass.Waiting || pass.Repaired {
		t.Fatal("completed batch did not validate its attached calendar", pass, err)
	}
}
