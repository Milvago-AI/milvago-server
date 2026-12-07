package app

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestHistoricalInventoryDiscoveryReadsRepeatedReportsUnderCurrentAuthority(t *testing.T) {
	p, store, q := historicalInventoryWebFixture(t)
	ctx := context.Background()
	q.Filters.Providers = nil
	if _, err := p.admin.Exec(ctx, `UPDATE public.discovery_observation_coverage SET covered_from=$2 WHERE organization_id=$1`, p.org, q.From); err != nil {
		t.Fatal(err)
	}
	setHistoricalAdditionalInventoryCoverage(t, p, q.From)
	for n := int64(1); n <= 18; n++ {
		if !writeDiscoveryIdentityPage(t, p, q.From.Add(time.Hour), n) {
			t.Fatal("missing historical report", n)
		}
	}
	_, request := historicalAuditPrepare(t, p, q)
	writeDiscoveryIdentityPage(t, p, q.From.Add(time.Hour), 19)
	job, err := store.claim(ctx, p.org, historicalTestID(1778))
	if err != nil {
		t.Fatal(err)
	}
	var cursor historicalEventCursor
	scanned, visible := 0, 0
	for range 4 {
		frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		page, err := historicalInventoryDiscoveryCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, q, request.Snapshot, cursor)
		rollbackReadmodelWork(frame)
		if err != nil {
			t.Fatal(err)
		}
		scanned += page.Scanned
		visible += len(page.Records)
		cursor = page.Next
		if cursor.Done {
			break
		}
	}
	if !cursor.Done || scanned != 19 || visible != 18 {
		t.Fatal("historical lane lost repeated reports or included late data", scanned, visible, cursor)
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM memberships WHERE organization_id=$1 AND user_id=$2`, p.org, p.user); err != nil {
		t.Fatal(err)
	}
	frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err == nil {
		defer rollbackReadmodelWork(frame)
		_, err = historicalInventoryDiscoveryCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, q, request.Snapshot, historicalEventCursor{})
	}
	if err == nil {
		t.Fatal("revoked authority read historical observations")
	}
}

func TestHistoricalInventoryDiscoveryRefusesUncoveredPrefix(t *testing.T) {
	p, store, q := historicalInventoryWebFixture(t)
	ctx := context.Background()
	q.Filters.Providers = nil
	_, request := historicalAuditPrepare(t, p, q)
	job, err := store.claim(ctx, p.org, historicalTestID(1779))
	if err != nil {
		t.Fatal(err)
	}
	frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(frame)
	page, err := historicalInventoryDiscoveryCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, q, request.Snapshot, historicalEventCursor{})
	if !errors.Is(err, errDiscoveryObservationCoverage) || page.Scanned != 0 || len(page.Records) != 0 {
		t.Fatal("incomplete history was silently accepted", page, err)
	}
}
