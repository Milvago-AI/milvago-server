package app

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"
)

func TestProductionVisibilityProofRejectsGapsLostReceiptsAndWrongCounters(t *testing.T) {
	now := time.Now()
	base := func() *productionProjectionVisibility {
		v := &productionProjectionVisibility{}
		v.admission(productionMixedReport{Classes: map[string]productionMixedSummary{
			"phase0_business": {Count: 10, MaxMS: 2001.1},
			"phase1_business": {Count: 10, MaxMS: 2002.1},
		}})
		v.record(now, now.Add(20*time.Millisecond), 2, 0, 2, true, 2, false)
		v.record(now.Add(500*time.Millisecond), now.Add(520*time.Millisecond), 4, 0, 4, true, 4, false)
		return v
	}
	if report := base().snapshot(); !report.qualified() || report.AdmissionMS != 2003 || report.MaxGapMS != 520 {
		t.Fatal("healthy visibility lost its conservative timing proof", report)
	}
	for _, kind := range []string{"gap", "lost-receipt", "invalid-cache", "wrong-counter", "stale-http", "wrong-cache-counter", "query-failed", "clock-backwards", "negative-count", "deadline"} {
		t.Run(kind, func(t *testing.T) {
			v := base()
			start, end := now.Add(time.Second), now.Add(1020*time.Millisecond)
			eligible, invisible, observed, valid, failed := 4, 0, 4, true, false
			published := 4
			switch kind {
			case "gap":
				end = now.Add(4 * time.Second)
			case "lost-receipt":
				invisible = 1
			case "invalid-cache":
				valid = false
			case "wrong-counter":
				observed = 3
			case "stale-http":
				published, observed = 400, 399
			case "wrong-cache-counter":
				published = 3
			case "query-failed":
				failed = true
			case "clock-backwards":
				start = now
			case "negative-count":
				eligible = -1
			case "deadline":
				v.admission(productionMixedReport{Classes: map[string]productionMixedSummary{
					"phase0_business": {Count: 10, MaxMS: 4490},
					"phase1_business": {Count: 10, MaxMS: 4490},
				}})
			}
			v.record(start, end, eligible, invisible, published, valid, observed, failed)
			if v.snapshot().qualified() {
				t.Fatal("invalid visibility evidence was accepted", kind)
			}
		})
	}
	for _, bad := range []float64{math.NaN(), math.Inf(1), -1, 5000, math.MaxFloat64} {
		v := base()
		v.admission(productionMixedReport{Classes: map[string]productionMixedSummary{"phase0_business": {Count: 1, MaxMS: bad}}})
		if v.snapshot().qualified() {
			t.Fatal("invalid admission delay was accepted")
		}
	}
}

func TestProductionVisibilityResponseRejectsMalformedAndDuplicateCounts(t *testing.T) {
	provider := "synthetic.example.invalid"
	good := []byte(`{"items":[{"id":"synthetic.example.invalid","family":"platform","observations":12}]}`)
	if count, err := productionVisibilityCount(good, provider); err != nil || count != 12 {
		t.Fatal("valid inventory counter was rejected", count, err)
	}
	for _, raw := range []string{
		"data:image/png;base64,AA==",
		`{"items":[{"id":"synthetic.example.invalid","family":"platform","observations":"image/png"}]}`,
		`{"items":[{"id":"synthetic.example.invalid","family":"platform","observations":-1}]}`,
		`{"items":[{"id":"synthetic.example.invalid","family":"platform","observations":1},{"id":"synthetic.example.invalid","family":"platform","observations":1}]}`,
		strings.Repeat("x", 65537),
	} {
		if _, err := productionVisibilityCount([]byte(raw), provider); err == nil {
			t.Fatal("invalid inventory visibility evidence was accepted")
		}
	}
}

func TestProductionVisibilityUnchangedRepublicationDoesNotImplyLostReceipts(t *testing.T) {
	p, pool, at := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	publishFixtureSnapshot(t, p)
	read := func(want, invisibleWant int) {
		t.Helper()
		eligible, invisible, valid, err := reducedMonthFreshness(ctx, p.observabilityFixture, at, snapshotFixtureHost, 0)
		if err != nil || eligible != want || invisible != invisibleWant || !valid {
			t.Fatal("transaction visibility evidence differs", eligible, invisible, valid, err)
		}
	}
	read(2, 0)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start)
 VALUES($1,$2,true,'shadow',date_trunc('hour',$3::timestamptz,'UTC')) ON CONFLICT DO NOTHING`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	if pass, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || pass.Published != 1 {
		t.Fatal("unchanged republication was not exercised", pass, err)
	}
	// The existing snapshot remains exact. Its publisher deliberately skips
	// another build within one second; no new source transaction needs inclusion.
	read(2, 0)
	var visits, roots int
	var lastAge, lastP99 float64
	if err := p.admin.QueryRow(ctx, productionProjectionFreshnessSQL, p.org).Scan(&visits, &roots, &lastAge, &lastP99); err != nil || lastAge < 5 {
		t.Fatal("fixture did not expose the last-rebuild age overestimate", lastAge, err)
	}
	t.Logf("unchanged_republication admitted_visible=2 invisible=0 last_rebuild_age_seconds=%.3f; historical unit timestamps, not capacity evidence", lastAge)
	seedPresenceReadmodel(t, p, at.Add(3*time.Minute), 3, snapshotFixtureHost, "observed", "presence")
	read(3, 1)
}

func TestProductionVisibilityScopesReplacementConnectionsAndRejectsMissingBuckets(t *testing.T) {
	p, _, at := newPresenceSnapshotFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	publishFixtureSnapshot(t, p)
	p.admin.Reset()

	// Reproduce the original false empty result after the fixture's connection
	// is replaced: its migration role is still subject to tenant row security.
	var naiveVisits, naiveRoots int
	var naiveMax, naiveP99 *float64
	if err := p.admin.QueryRow(ctx, productionProjectionFreshnessSQL, p.org).Scan(&naiveVisits, &naiveRoots, &naiveMax, &naiveP99); err != nil ||
		naiveVisits != 0 || naiveRoots != 0 || naiveMax != nil || naiveP99 != nil {
		t.Fatal("replacement connection did not reproduce missing session scope", naiveVisits, naiveRoots, err)
	}
	var callerJIT string
	if err := p.admin.QueryRow(ctx, "SHOW jit").Scan(&callerJIT); err != nil {
		t.Fatal(err)
	}
	visits, roots, _, _, err := readProductionProjectionFreshness(ctx, p.observabilityFixture)
	if err != nil || visits != 2 || roots != 2 {
		t.Fatal("scoped reconciliation lost committed projections", visits, roots, err)
	}
	eligible, invisible, valid, err := reducedMonthFreshness(ctx, p.observabilityFixture, at, snapshotFixtureHost, 0)
	if err != nil || eligible != 2 || invisible != 0 || !valid {
		t.Fatal("scoped receipt observer lost committed facts", eligible, invisible, valid, err)
	}
	var scope, jit string
	if err = p.admin.QueryRow(ctx, `SELECT coalesce(current_setting('milvago.organization_id',true),''),current_setting('jit')`).Scan(&scope, &jit); err != nil || scope != "" || jit != callerJIT {
		t.Fatal("observation leaked transaction-local settings", scope, jit, err)
	}
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,queued_at)
 VALUES($1,$2,true,'shadow',date_trunc('hour',$3::timestamptz,'UTC'),clock_timestamp()-interval '2 seconds') ON CONFLICT DO NOTHING`, p.org, p.device, at); err != nil {
		rollbackReadmodelWork(tx)
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if age, err := readProductionProjectorQueueAge(ctx, p.observabilityFixture); err != nil || age < 2000 {
		t.Fatal("replacement connection concealed queued work", age, err)
	}
	if pending, err := readProductionProjectorQueueCount(ctx, p.observabilityFixture); err != nil || pending != 1 {
		t.Fatal("replacement connection concealed pending work", pending, err)
	}

	// An absent model must remain a failure, even though the aggregate query
	// produces one SQL row. Never coalesce unknown rebuild age into a zero.
	tx, err = tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, "DELETE FROM public.readmodel_presence_buckets WHERE organization_id=$1", p.org); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	visits, roots, _, _, err = readProductionProjectionFreshness(ctx, p.observabilityFixture)
	if err == nil || visits != 0 || roots != 0 {
		t.Fatal("missing projection buckets were accepted", visits, roots, err)
	}
}

func TestProductionVisibilityPublishedCountSupportsInlineAndRowStorage(t *testing.T) {
	p, _, _ := newPresenceSnapshotFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	publishFixtureSnapshot(t, p)
	assertCount := func() {
		t.Helper()
		if count, err := productionPublishedPresenceCount(ctx, p.observabilityFixture, snapshotFixtureHost); err != nil || count != 2 {
			t.Fatal("published provider total differs", count, err)
		}
		if count, err := productionPublishedPresenceCount(ctx, p.observabilityFixture, "absent.example.invalid"); err != nil || count != 0 {
			t.Fatal("provider scope admitted unrelated counters", count, err)
		}
	}
	assertCount()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_presence_snapshot_rows
 (organization_id,provider,visits,blocked,devices,accounts,last_seen,first_seen,expiration_schedule)
 SELECT s.organization_id,j->>'provider',(j->>'visits')::bigint,(j->>'blocked')::bigint,
 (j->>'devices')::bigint,(j->>'accounts')::bigint,(j->>'last_seen')::timestamptz,(j->>'first_seen')::timestamptz,'[]'::jsonb
 FROM public.readmodel_presence_snapshots s CROSS JOIN LATERAL jsonb_array_elements(s.payload) j WHERE s.organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE public.readmodel_presence_snapshots SET row_store=true,payload='[]' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	p.admin.Reset()
	assertCount()
}
