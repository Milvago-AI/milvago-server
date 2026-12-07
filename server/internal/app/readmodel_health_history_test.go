package app

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func newHealthHistoryFixture(t *testing.T) *projectionFixture {
	t.Helper()
	p := newHealthProviderBackfillFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for range 2 {
		if err = initializeReadmodelHealthRead(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal(err)
		}
		if err = initializeReadmodelHealthHistory(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE public.settings SET retention_days=10 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION public.read_health_provider_history(uuid,timestamptz,timestamptz),public.read_health_provider_totals(uuid,integer)`); err != nil {
			t.Error(err)
		}
	})
	for range 11 {
		day, err := nextHealthProviderBackfillDay(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		if pass, err := enqueueHealthProviderBackfill(ctx, p.admin, p.org, day); err != nil || !pass.Complete {
			t.Fatal(pass, err)
		}
	}
	if ready, err := certifyHealthProviderCoverage(ctx, p.admin, p.org); err != nil || !ready {
		t.Fatal(ready, err)
	}
	return p
}

func TestHealthProviderHistoryMatchesLegacyBeforeAndAfterPublicationWithoutSending(t *testing.T) {
	p := newHealthHistoryFixture(t)
	ctx := context.Background()
	dayEnd := time.Now().UTC().Truncate(24 * time.Hour)
	since := dayEnd.Add(-8 * 24 * time.Hour)
	for _, day := range []time.Time{dayEnd.AddDate(0, 0, -1), dayEnd.AddDate(0, 0, -3)} {
		for _, table := range []string{"detector_health", "detector_candidate_observations"} {
			if err := prepareFactStorageDay(ctx, p.admin, table, day); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.detector_health(organization_id,device_id,id,received_at,expires_at,payload)
 SELECT $1,$2,md5('health-history-'||n)::uuid,statement_timestamp()-interval '1 hour',statement_timestamp()+interval '1 day',
 jsonb_build_object('window_start',CASE n WHEN 4 THEN $3::timestamptz-interval '1 day' ELSE
 $4::timestamptz-CASE n WHEN 3 THEN interval '3 days' ELSE interval '1 hour' END-interval '1 minute' END,
 'window_end',$4::timestamptz-CASE n WHEN 3 THEN interval '3 days' ELSE interval '1 hour' END,
 'catalog_revision',7,'candidates','[]'::jsonb,'providers',jsonb_build_array(jsonb_build_object(
 'provider','synthetic-history','navigations',n,'prompts_network',2*n,'prompts_dom',3*n)))
 FROM generate_series(1,4)n`, p.org, p.device, since, dayEnd); err != nil {
		t.Fatal(err)
	}
	type values struct {
		Provider                                               string
		Revision, Devices, Network, DOM, Navigations, Previous int64
	}
	compare := func(want values) {
		t.Helper()
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
			t.Fatal(err)
		}
		oldRows, err := tx.Query(ctx, legacyHealthProviderHistorySQL, dayEnd, since, dayEnd.Add(-24*time.Hour), dayEnd.Add(-8*24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		old, err := pgx.CollectRows(oldRows, pgx.RowToStructByPos[values])
		if err != nil {
			t.Fatal(err)
		}
		rows, err := queryPublisherHealthCounters(ctx, tx, dayEnd, since)
		if err != nil {
			t.Fatal(err)
		}
		current, err := pgx.CollectRows(rows, pgx.RowToStructByPos[values])
		if err != nil {
			t.Fatal(err)
		}
		if len(current) != 1 || current[0] != want || !reflect.DeepEqual(old, current) {
			t.Fatal("typed historical health changed counters or consent window", old, current, want)
		}
		state := publisherSnapshotState{known: map[string]bool{"synthetic-history": true}, counts: map[publisherHealthKey]*publisherSums{}, dayEnd: dayEnd}
		if err = state.publisherAddHealth(ctx, tx, since); err != nil {
			t.Fatal("local publisher preparation could not use typed history", err)
		}
		sum := state.counts[publisherHealthKey{"synthetic-history", 7}]
		if sum == nil || sum.devices != want.Devices || sum.network != want.Network || sum.dom != want.DOM || sum.navigations != want.Navigations || sum.previous != want.Previous {
			t.Fatal("local historical preparation changed typed counts", sum, want)
		}
	}
	compare(values{"synthetic-history", 7, 1, 6, 9, 3, 15})
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, p.admin, p.org, 32, 32); err != nil || pass.Reports != 4 {
		t.Fatal(pass, err)
	}
	compare(values{"synthetic-history", 7, 1, 6, 9, 3, 15})
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.detector_health WHERE organization_id=$1 AND id=md5('health-history-1')::uuid`, p.org); err != nil {
		t.Fatal(err)
	}
	compare(values{"synthetic-history", 7, 1, 4, 6, 2, 15})
	var exact bool
	if err := p.admin.QueryRow(ctx, `SELECT count(*)=4 AND count(*) FILTER(WHERE window_start IS NOT NULL)=4 FROM public.health_provider_observations WHERE organization_id=$1`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("typed source windows or pending delete custody were lost", exact, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=configuration||'{"share_health":true}'::jsonb,
 revision=revision+1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	tx, err := beginDatabaseTx(ctx, p.a.db)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	_, consents, root, _, err := p.a.publisherSnapshot(ctx, tx)
	if err != nil || root != p.org || len(consents) == 0 {
		t.Fatal("actual local publisher snapshot did not establish full privacy context", root, len(consents), err)
	}
}
