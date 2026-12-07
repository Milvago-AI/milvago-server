package app

import (
	"context"
	"testing"
	"time"
)

func TestProductionEndurancePreloadUsesAdmittedTransactionSize(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	f, _, devices := newProductionEnduranceFleetFixture(t)
	if err := initializeProductionReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	var revision int64
	var today time.Time
	if err := f.admin.QueryRow(ctx, `SELECT max(revision),date_trunc('day',clock_timestamp(),'UTC') FROM detection_catalogs`).Scan(&revision, &today); err != nil {
		t.Fatal(err)
	}
	base := today.Add(-24 * time.Hour)
	prepareFixtureFactDay(t, f.admin, base)
	host := productionPresenceProvider(t, f, revision)
	productionEndurancePreload(t, ctx, f, devices, host, base, 201)
	var total, largest, transactions int
	// Observe committed MVCC groups rather than the loader's chosen loop size.
	// Synthetic setup must respect the same 100-event bound as the wire API.
	err := f.admin.QueryRow(ctx, `WITH groups AS (
 SELECT xmin::text,count(*) AS facts FROM public.shadow_events WHERE organization_id=$1 GROUP BY xmin::text
) SELECT coalesce(sum(facts),0)::integer,coalesce(max(facts),0)::integer,count(*)::integer FROM groups`, f.org).Scan(&total, &largest, &transactions)
	if err != nil || total != 201 || largest > 100 || transactions < 3 {
		t.Fatal("physical preload exceeded the admitted transaction bound", total, largest, transactions, err)
	}
}
