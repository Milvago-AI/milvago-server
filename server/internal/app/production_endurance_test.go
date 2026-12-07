package app

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Fixed profiles prevent a typo from launching an unbounded qualification.
func productionEnduranceProfile(value string) (seconds, facts int, ok bool) {
	switch value {
	case "smoke":
		return 90, 128000, true
	case "live-smoke":
		return 180, 512000, true
	case "12h":
		return 12 * 60 * 60, 4096000, true
	default:
		return 0, 0, false
	}
}

func (o productionMixedOptions) businessRate(phase int) int {
	if o.SustainedRate == 278 {
		return 278
	}
	return productionMixedBusinessRate(o.PeakOnly, phase)
}

// Keep the measured profile and its protocol-cadence regression coupled.
func productionEnduranceTrafficHealthRounds() int {
	return 6
}

func TestProductionEnduranceUsesBrowserReportingCadence(t *testing.T) {
	const seconds = 12 * 60 * 60
	const heartbeatRate = 1600
	const browserPeriodSeconds = 30
	rounds := productionEnduranceTrafficHealthRounds()
	got := productionEnduranceHealthCount(seconds*heartbeatRate, rounds)
	want := 8000 * seconds / browserPeriodSeconds
	if got != want {
		t.Fatalf("browser_profile_health_count got=%d want=%d period_seconds=%d", got, want, browserPeriodSeconds)
	}
	var perDevice [8000]int
	for index := range browserPeriodSeconds * heartbeatRate {
		if productionEnduranceHealthDue(index, rounds) {
			perDevice[index%len(perDevice)]++
		}
	}
	for _, count := range perDevice {
		if count != 1 {
			t.Fatal("browser health schedule must cover every device once per thirty seconds")
		}
	}
}

func (o productionMixedOptions) healthRounds() int {
	if o.HealthRounds == 36 {
		return 36
	}
	return 6
}

func productionEnduranceHealthDue(index, rounds int) bool {
	return index >= 0 && rounds > 0 && (index/8000+index%8000)%rounds == 0
}

func productionEnduranceHealthCount(heartbeats, rounds int) int {
	if heartbeats <= 0 || (rounds != 6 && rounds != 36) {
		return 0
	}
	count := heartbeats / (rounds * 8000) * 8000
	left := heartbeats % (rounds * 8000)
	for round := 0; left > 0; round++ {
		width := min(8000, left)
		first := (rounds - round%rounds) % rounds
		if width > first {
			count += 1 + (width-1-first)/rounds
		}
		left -= width
	}
	return count
}

// Rotate both event kinds through the entire fleet, preserving an exact half
// of each kind for every complete pair and keeping existing short tests intact.
func productionEndurancePresence(index int) bool {
	return (index+index/8000)%2 == 0
}

// The live mix has 8000 named threads; preload has
// 8000 different named threads. The default 24h window can age preload out.
// This is a consistency bound, not an exact dynamic-count oracle.
func productionEnduranceCurrentConversationsValid(total *int, items int, steady bool) bool {
	return total != nil && *total >= 0 && *total <= 16000 && items == min(*total, 50) && (!steady || *total >= 8000)
}

func TestProductionEnduranceBoundsAndSchedule(t *testing.T) {
	for _, profile := range []struct {
		name           string
		seconds, facts int
	}{{"smoke", 90, 128000}, {"live-smoke", 180, 512000}, {"12h", 43200, 4096000}} {
		seconds, facts, ok := productionEnduranceProfile(profile.name)
		if !ok || seconds != profile.seconds || facts != profile.facts {
			t.Fatal("endurance profile changed its physical or duration bounds", profile.name)
		}
	}
	var kinds [8000][2]int
	for n := 0; n < 16000; n++ {
		kind := 0
		if productionEndurancePresence(n) {
			kind = 1
		}
		kinds[n%8000][kind]++
	}
	for _, seen := range kinds {
		if seen != [2]int{1, 1} {
			t.Fatal("the live mix did not exercise both kinds on every device", seen)
		}
	}
	if productionEnduranceCurrentConversationsValid(nil, 0, false) {
		t.Fatal("a missing total was accepted as an empty current list")
	}
	for _, row := range []struct {
		total, items int
		steady, want bool
	}{
		{0, 0, false, true}, {24, 24, false, true}, {8000, 50, true, true}, {16000, 50, true, true},
		{-1, 0, false, false}, {16001, 50, false, false}, {8000, 49, true, false}, {7999, 50, true, false},
		{0, 25, false, false}, {24, 25, false, false}, {0, 0, true, false},
	} {
		if productionEnduranceCurrentConversationsValid(&row.total, row.items, row.steady) != row.want {
			t.Fatal("invalid live Conversations consistency oracle", row)
		}
	}
	for _, bad := range []string{"", "12", "12H", "43200", "-1", "image/png", "{}", "12h\n"} {
		if _, _, ok := productionEnduranceProfile(bad); ok {
			t.Fatal("unsupported endurance profile accepted")
		}
	}
	if seconds, facts, ok := productionEnduranceProfile("12h"); !ok || seconds != 43200 || facts != 4096000 {
		t.Fatal("the qualification contract changed")
	}
	for _, rounds := range []int{6, 36} {
		seen := make([]int, 8000)
		count := 0
		for n := 0; n < rounds*8000; n++ {
			if productionEnduranceHealthDue(n, rounds) {
				seen[n%8000]++
				count++
			}
			if n%7999 == 0 && productionEnduranceHealthCount(n+1, rounds) != count {
				t.Fatal("health receipt oracle disagrees with offered work")
			}
			if rounds == 6 && productionEnduranceHealthDue(n, rounds) != productionMixedHealthDue(n) {
				t.Fatal("existing short qualification schedule changed")
			}
		}
		for _, value := range seen {
			if value != 1 {
				t.Fatal("health rotation starved or duplicated a device")
			}
		}
		if productionEnduranceHealthCount(rounds*8000, rounds) != 8000 {
			t.Fatal("full reporting rotation has the wrong cardinality")
		}
	}
	for phase := range 2 {
		if (productionMixedOptions{SustainedRate: 278}).businessRate(phase) != 278 ||
			(productionMixedOptions{}).businessRate(phase) != productionMixedBusinessRate(false, phase) {
			t.Fatal("nominal or existing peak rate changed")
		}
	}
}

func TestProductionEndurancePreloadBarrierIncludesIndependentQueues(t *testing.T) {
	f, _, devices := newProductionEnduranceFleetFixture(t)
	ctx := context.Background()
	if err := initializeProductionReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector)
 VALUES($1,$2,'e443ffff-0000-4000-8000-000000000001',clock_timestamp(),'navigation','chatgpt.com','browser','chrome','observed',1,0,'unknown','presence')`, f.org, devices[0]); err != nil {
		t.Fatal(err)
	}
	// Reproduce the old oracle's blind spot without changing a product grant:
	// the shared queue is empty while an independent producer still has work.
	if _, err := f.admin.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1`, f.org); err != nil {
		t.Fatal(err)
	}
	var main, secondary int
	if err := f.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1),(SELECT count(*) FROM public.readmodel_shadow_overview_work WHERE organization_id=$1)`, f.org).Scan(&main, &secondary); err != nil || main != 0 || secondary == 0 {
		t.Fatal("preload barrier counterexample was not established", main, secondary, err)
	}
	if pending, err := readProductionProjectorQueueCount(ctx, f); err != nil || pending == 0 {
		t.Fatal("preload barrier accepted an incomplete independent model", pending, err)
	}
	// An empty queue is also insufficient while an independent producer has
	// not finished enumerating its history. Only this negative fixture writes
	// synthetic coverage flags; the workload itself waits for the real worker.
	for _, name := range []string{"readmodel_work", "readmodel_shadow_overview_work", "readmodel_discovery_current_work"} {
		if _, err := f.admin.Exec(ctx, `DELETE FROM public.`+name+` WHERE organization_id=$1`, f.org); err != nil {
			t.Fatal(err)
		}
	}
	if pending, err := readProductionProjectorQueueCount(ctx, f); err != nil || pending != 0 {
		t.Fatal("empty-queue producer counterexample was not isolated", pending, err)
	}
	if ready, err := readProductionPreloadProducersComplete(ctx, f); err != nil || ready {
		t.Fatal("empty queues concealed an unfinished producer census", ready, err)
	}
	for _, name := range []string{"readmodel_content_coverage", "readmodel_shadow_overview_coverage"} {
		if _, err := f.admin.Exec(ctx, `INSERT INTO public.`+name+`(organization_id,day,completed)
 SELECT $1,(statement_timestamp() AT TIME ZONE 'UTC')::date-n,true FROM generate_series(0,2) n
 ON CONFLICT(organization_id,day) DO UPDATE SET completed=true`, f.org); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.readmodel_discovery_current_coverage(organization_id,completed)
 VALUES($1,true) ON CONFLICT(organization_id) DO UPDATE SET completed=true`, f.org); err != nil {
		t.Fatal(err)
	}
	if ready, err := readProductionPreloadProducersComplete(ctx, f); err != nil || !ready {
		t.Fatal("complete producer coverage was not recognized", ready, err)
	}
	if _, err := f.admin.Exec(ctx, `UPDATE public.readmodel_shadow_overview_coverage SET completed=false
 WHERE organization_id=$1 AND day=(statement_timestamp() AT TIME ZONE 'UTC')::date-1`, f.org); err != nil {
		t.Fatal(err)
	}
	if ready, err := readProductionPreloadProducersComplete(ctx, f); err != nil || ready {
		t.Fatal("partial overview census was accepted", ready, err)
	}
}

func readProductionPreloadProducersComplete(ctx context.Context, f *observabilityFixture) (bool, error) {
	tx, err := productionObservationTx(ctx, f)
	if err != nil {
		return false, err
	}
	defer rollbackReadmodelWork(tx)
	var ready bool
	err = tx.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.readmodel_content_coverage WHERE organization_id=$1 AND completed
  AND day BETWEEN (statement_timestamp() AT TIME ZONE 'UTC')::date-2 AND (statement_timestamp() AT TIME ZONE 'UTC')::date)=3
 AND (SELECT count(*) FROM public.readmodel_shadow_overview_coverage WHERE organization_id=$1 AND completed
  AND day BETWEEN (statement_timestamp() AT TIME ZONE 'UTC')::date-2 AND (statement_timestamp() AT TIME ZONE 'UTC')::date)=3
 AND EXISTS(SELECT 1 FROM public.readmodel_discovery_current_coverage WHERE organization_id=$1 AND completed)`, f.org).Scan(&ready)
	return ready, err
}

// The API handlers and restricted Go workers are the product implementation.
// Human sessions and preload are synthetic; this does not qualify a licensed
// image login, browser MFA, or three physical years of customer data.
func TestProductionPreloadedEndurance(t *testing.T) {
	value := os.Getenv("MILVAGO_PRODUCTION_ENDURANCE")
	if value == "" {
		t.Skip("requires an owned disk fixture and an explicit endurance profile")
	}
	seconds, facts, ok := productionEnduranceProfile(value)
	if !ok || os.Getenv("MILVAGO_PRODUCTION_ENDURANCE_DISK") != "1" ||
		os.Getenv("MILVAGO_PRODUCTION_REAL_PROJECTOR") != "1" {
		t.Fatal("endurance requires a closed profile, physical disk and real projector")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(seconds)*time.Second+90*time.Minute)
	defer cancel()
	f, credentials, devices := newProductionEnduranceFleetFixture(t)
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
	liveHost := productionPresenceProvider(t, f, revision, host)
	projectors := startProductionProjectors(t, f)
	startProductionMixedHealthWorker(t, f)
	productionEndurancePreload(t, ctx, f, devices, host, base, facts)
	settingsTx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := f.a.effectiveShadow(ctx, settingsTx, f.org, devices[0])
	rollbackReadmodelWork(settingsTx)
	if err != nil {
		t.Fatal(err)
	}
	maintenance, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- RunPartitionMaintenance(maintenance, Config{Role: RolePartitions, MigrationURL: f.a.config.MigrationURL}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	defer func() {
		stop()
		select {
		case err := <-done:
			if err != nil {
				t.Error("endurance partition maintenance failed", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("endurance partition maintenance did not stop")
		}
	}()
	// Preload is not part of the twelve-hour measurement. No derived rows are
	// fabricated: wait for the shipped worker to publish the physical history.
	drain, endDrain := context.WithTimeout(ctx, 60*time.Minute)
	defer endDrain()
	for {
		complete, err := readProductionPreloadProducersComplete(drain, f)
		if err != nil {
			t.Fatal("preload producer census failed", err)
		}
		// A completed producer checkpoint commits atomically with its last
		// enqueues. Check queues afterwards, so a transient empty gap cannot
		// admit the measurement before that historical work exists.
		pending, err := readProductionProjectorQueueCount(drain, f)
		if err != nil {
			t.Fatal("preload projection drain failed", err)
		}
		if pending == 0 && complete {
			t.Log("endurance_preload_all_producer_censuses_and_queues_ready real_workers=true")
			break
		}
		if !productionMixedWait(drain, time.Now().Add(time.Second)) {
			t.Fatal("preload projections did not drain")
		}
	}
	var conversationTrace *productionConversationTrace
	if seconds >= 180 {
		awaitProductionConversationPublication(t, ctx, f)
		var restore func()
		conversationTrace, restore = traceProductionConversationsFixture(t, f)
		defer restore()
		defer conversationTrace.stop()
		installProductionConversationsSQLPlan(f, conversationTrace.query)
	}
	if err := f.a.OpenServingPools(ctx); err != nil {
		t.Fatal(err)
	}
	defer f.a.CloseServingPools()
	server := httptest.NewServer(f.a.Handler())
	defer server.Close()
	preflight := &http.Client{Timeout: 5 * time.Second}
	awaitReducedMonthPreparation(t, ctx, f, preflight, server.URL, host, facts/4, facts/16)
	load, endLoad := context.WithTimeout(ctx, time.Duration(seconds)*time.Second+15*time.Minute)
	defer endLoad()
	// This fixture has no identity provider: keep its synthetic observer session
	// valid for this measurement, without altering any delivered session policy.
	if _, err := f.admin.Exec(ctx, `UPDATE sessions SET expires_at=$2,identity_expires_at=$2 WHERE token_hash=$1`, hash(f.owner.Value), time.Now().Add(time.Duration(seconds+600)*time.Second)); err != nil {
		t.Fatal(err)
	}
	if conversationTrace != nil {
		if !productionEnduranceConversationPreflight(t, ctx, f, server.URL, base) {
			t.Fatal("physical conversation preflight failed; timed endurance was not started")
		}
		conversationTrace.stop()
	}
	preparationRetries, err := projectors.beginEnduranceMeasurement(cancel)
	if err != nil {
		t.Fatal("preload warning classification failed; timed endurance was not started", err)
	}
	t.Logf("endurance_warning_measurement_boundary preparation_lock_retries=%d preparation_other=0 fully_caught_up=true measured_warning_limit=0", preparationRetries)
	projectors.queueAgeMS.Store(0)
	projectors.queueSamples.Store(0)
	projectors.queueErrors.Store(0)
	started := time.Now().Add(15 * time.Second)
	readerDone := productionEnduranceReaders(t, load, f, server.URL, host, base, facts/4, facts/16, started, seconds, endLoad)
	resetProductionPhysicalSQLProfile(t, ctx)
	// Diagnostics retain queue evidence through the live-count observation.
	// Full endurance still cancels immediately on the unchanged freshness bound.
	stopQueueWatch := productionEnduranceWatchQueues(t, load, f, endLoad, seconds == 12*60*60)
	defer stopQueueWatch()
	t.Logf("endurance_measurement_begin profile=%s seconds=%d preloaded_source_facts=%d devices=8000 business_per_second=278 heartbeat_per_second=1600 health_cadence_seconds=%d health_http_separate=true policy_cadence_seconds=30 catalogue_cadence_seconds=60 people=100 console_requests_per_second=10 isolated_source_handlers=true", value, seconds, facts, 5*productionEnduranceTrafficHealthRounds())
	offered := runProductionMixedFleetTraffic(t, load, f, credentials, server.URL, productionMixedOptions{
		PhaseTicks: seconds * 100 / 2, StartedAt: started, ExistingFacts: facts, ExistingReceipts: facts,
		WithOutbox: true, WithWorker: true, WithConversations: true, WithHealth: true,
		Projection: projectors, PresenceProvider: liveHost, Catalogue: revision, ShadowRevision: settings.Revision,
		SustainedRate: 278, HealthRounds: productionEnduranceTrafficHealthRounds(),
		SeparateHealth: true, AgentControls: true,
		AcknowledgedDevices: devices,
		CancelLoad:          endLoad,
	})
	t.Logf("endurance_traffic_end scheduled_seconds=%d elapsed_seconds=%.3f", seconds, time.Since(started).Seconds())
	select {
	case <-readerDone:
	case <-load.Done():
		t.Fatal("authenticated readers failed to complete", load.Err())
	}
	// The existing oracle checks live facts and receipts independently. Preload
	// does not share its correlation namespace, so conversation custody is exact.
	productionEnduranceReconcile(t, load, f, projectors, offered, facts, stopQueueWatch)
	if elapsed := time.Since(started); elapsed < time.Duration(seconds)*time.Second {
		t.Fatal("measurement ended before its declared duration", elapsed)
	}
	t.Logf("endurance_measurement_end profile=%s elapsed_seconds=%.3f acknowledged_business=%d preloaded_source_facts=%d", value, time.Since(started).Seconds(), offered, facts)
}

func productionEnduranceReconcile(t *testing.T, ctx context.Context, f *observabilityFixture, p *productionProjectors, offered, preload int, stopQueueWatch func()) {
	t.Helper()
	drain, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		pending, err := readProductionProjectorQueueCount(drain, f)
		ready := false
		if err == nil && pending == 0 {
			ready, err = p.visibility.finalReady(drain, f, offered/2)
		}
		if err != nil {
			t.Fatal("endurance live visibility oracle failed", err)
		}
		if pending == 0 && ready {
			break
		}
		if !productionMixedWait(drain, time.Now().Add(20*time.Millisecond)) {
			productionEnduranceQueueDiagnostic(t, f)
			t.Fatal("endurance projections missed final five-second freshness", pending, ready, p.queueAgeMS.Load())
		}
	}
	// The live queue guard ends only after final ACK visibility has passed.
	// Offline scans may then retain the fixture administrator connection.
	stopQueueWatch()
	p.cancel()
	p.done.Wait()
	report := p.visibility.snapshot()
	warnings := p.runtimeWarningCounts()
	t.Logf("endurance_projector_warnings total=%d preparation_lock_retries=%d preparation_other=%d measured=%d", warnings.Total, warnings.PreparationLockRetries, warnings.PreparationOther, warnings.Measured)
	if !report.qualified() || warnings.Measured != 0 || warnings.PreparationOther != 0 || warnings.Total != warnings.PreparationLockRetries+warnings.Measured || p.queueAgeMS.Load() >= 5000 || p.queueErrors.Load() != 0 || p.queueSamples.Load() == 0 {
		t.Error("endurance freshness or worker checks failed", report, warnings, p.queueAgeMS.Load(), p.queueErrors.Load())
	}
	// Full offline custody checks have their own bounded budget. Their scan time
	// is not counted as an interactive API latency or used to extend its timeout.
	audit, stop := context.WithTimeout(ctx, 10*time.Minute)
	defer stop()
	// Workers are now stopped. An expired header remains a valid historical
	// XID proof for this offline audit; API freshness was already checked live.
	eligible, invisible, _, err := reducedMonthFreshness(audit, f, p.visibility.from, p.visibility.provider, 0)
	if err != nil || eligible != offered/2 || invisible != 0 {
		t.Fatal("offline exhaustive receipt snapshot reconciliation failed", eligible, invisible, err)
	}
	var visits, roots int
	if err := f.admin.QueryRow(audit, `SELECT (SELECT coalesce(sum(visits),0)::integer FROM public.readmodel_presence_hours WHERE organization_id=$1),(SELECT coalesce(sum(source_events),0)::integer FROM public.readmodel_presence_buckets WHERE organization_id=$1)`, f.org).Scan(&visits, &roots); err != nil || visits != offered/2+preload/4 || roots != visits {
		t.Fatal("endurance physical source and presence custody disagree", visits, roots, err)
	}
	var sourceTotal, namedDevices int
	for first := 0; first < 8000; first += 100 {
		devices := make([]string, 100)
		for i := range devices {
			devices[i] = fmt.Sprintf("40000000-0000-4000-8000-%012d", first+i)
		}
		tx, err := productionObservationTx(audit, f)
		if err != nil {
			t.Fatal(err)
		}
		var source, mismatches, named int
		err = tx.QueryRow(audit, `WITH expected AS MATERIALIZED (
 SELECT device_id,date_trunc('hour',occurred_at,'UTC') bucket_start,source,tool,provider,correlation_id,min(conversation_id) minimum
 FROM public.shadow_events WHERE organization_id=$1 AND device_id=ANY($2::uuid[]) AND correlation_id LIKE 'synthetic-mixed-correlation-%' AND conversation_id<>''
 GROUP BY device_id,date_trunc('hour',occurred_at,'UTC'),source,tool,provider,correlation_id),actual AS MATERIALIZED (
 SELECT device_id,bucket_start,source,tool,provider,correlation_id,conversation_id minimum FROM public.readmodel_conversation_correlations
 WHERE organization_id=$1 AND device_id=ANY($2::uuid[]) AND correlation_id LIKE 'synthetic-mixed-correlation-%')
 SELECT count(*) FILTER(WHERE e.device_id IS NOT NULL)::integer,count(*) FILTER(WHERE e.minimum IS DISTINCT FROM a.minimum)::integer,count(DISTINCT e.device_id)::integer
 FROM expected e FULL JOIN actual a USING(device_id,bucket_start,source,tool,provider,correlation_id)`, f.org, devices).Scan(&source, &mismatches, &named)
		rollbackReadmodelWork(tx)
		if err != nil || mismatches != 0 {
			t.Fatal("endurance conversation custody mismatch", first, mismatches, err)
		}
		sourceTotal += source
		namedDevices += named
	}
	if sourceTotal != offered/2 || namedDevices != 8000 {
		t.Fatal("endurance lost acknowledged conversations or skipped live devices", sourceTotal, offered/2, namedDevices)
	}
	t.Logf("endurance_custody presence=%d conversation_minima=%d active_conversation_devices=%d mismatches=0 queue_max_age_ms=%d visibility=%+v", visits, sourceTotal, namedDevices, p.queueAgeMS.Load(), report)
}

func productionEnduranceQueueDiagnostic(t *testing.T, f *observabilityFixture) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var raw []byte
	err := f.admin.QueryRow(ctx, `SELECT jsonb_build_object(
 'main',(SELECT coalesce(jsonb_object_agg(family,pending),'{}'::jsonb) FROM(SELECT family,count(*) pending FROM public.readmodel_work WHERE organization_id=$1 GROUP BY family)x),
 'overview',(SELECT count(*) FROM public.readmodel_shadow_overview_work WHERE organization_id=$1),
 'discovery',(SELECT count(*) FROM public.readmodel_discovery_current_work WHERE organization_id=$1),
 'content_days_complete',(SELECT count(*) FROM public.readmodel_content_coverage WHERE organization_id=$1 AND completed),
 'backfills_incomplete',(SELECT count(*) FROM public.readmodel_backfills WHERE organization_id=$1 AND NOT completed))`, f.org).Scan(&raw)
	if err == nil && len(raw) < 4096 {
		t.Logf("endurance_queue_diagnostic=%s", raw)
	} else {
		t.Log("endurance queue diagnostic unavailable")
	}
}

func productionEndurancePreload(t *testing.T, ctx context.Context, f *observabilityFixture, devices []string, host string, base time.Time, facts int) {
	t.Helper()
	started := time.Now()
	// Keep synthetic setup transactions within the API's admitted batch size.
	// Larger administrative inserts can monopolize locks before measurement.
	const transactionFacts = 100
	for first := 1; first <= facts; first += transactionFacts {
		last := min(first+transactionFacts-1, facts)
		tag, err := f.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,detector,user_key,conversation_id,correlation_id)
 SELECT $1,('40000000-0000-4000-8000-'||lpad(((n-1)%8000)::text,12,'0'))::uuid,
 ('e4430000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,
 $2::timestamptz+(((n-1)/8000)%12)*interval '1 hour'+((n-1)%8000)*interval '1 microsecond',
 CASE WHEN ((n-1)/8000)%4=0 THEN 'navigation' WHEN n%2=0 THEN 'response' ELSE 'prompt' END,
 CASE WHEN ((n-1)/8000)%4=0 THEN $3 ELSE 'chatgpt.com' END,'chrome','browser',
 CASE WHEN ((n-1)/8000)%16=0 THEN 'blocked' ELSE 'observed' END,1,1024,'unknown',
 CASE WHEN ((n-1)/8000)%4=0 THEN 'presence' ELSE 'network' END,
 md5('endurance-user-'||((n-1)%8000))||md5('endurance-salt-'||((n-1)%8000)),
 CASE WHEN ((n-1)/8000)%4=0 THEN '' ELSE 'preload-thread-'||((n-1)%8000)::text END,
 CASE WHEN ((n-1)/8000)%4=0 THEN '' ELSE 'preload-correlation-'||((n-1)%8000)::text||'-'||(((n-1)/8000)%12)::text END
 FROM generate_series($4::integer,$5::integer)n`, f.org, base, host, first, last)
		if err != nil || tag.RowsAffected() != int64(last-first+1) {
			t.Fatal("physical preload lost source rows", first, err)
		}
		if last%64000 == 0 || last == facts {
			t.Logf("endurance_preload committed_facts=%d elapsed_seconds=%.3f", last, time.Since(started).Seconds())
		}
	}
	// Real AEAD ciphertext is incompressible even though the synthetic plaintext
	// is small. Every envelope has its own nonce, event identity and purpose.
	plain := make([]byte, 768)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	body, err := json.Marshal(map[string]string{"prompt": base64.RawStdEncoding.EncodeToString(plain)})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	content := 0
	for first := 8001; first <= facts; first += 32 * 100 {
		tx, err := f.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var batch pgx.Batch
		for n := first; n <= min(first+32*99, facts); n += 32 {
			device, id := devices[(n-1)%8000], fmt.Sprintf("e4430000-0000-4000-8000-%012d", n)
			sealed, sealErr := f.a.sealShadow(f.org, "event:"+device+":"+id, body)
			if sealErr != nil {
				tx.Rollback(ctx)
				t.Fatal(sealErr)
			}
			at := base.Add(time.Duration(((n-1)/8000)%12)*time.Hour + time.Duration((n-1)%8000)*time.Microsecond)
			batch.Queue(`INSERT INTO public.shadow_content(organization_id,device_id,event_id,event_occurred_at,encrypted,expires_at) VALUES($1,$2,$3,$4,$5,$6)`, f.org, device, id, at, []byte(sealed), time.Now().Add(48*time.Hour))
			content++
		}
		result := tx.SendBatch(ctx, &batch)
		for range batch.Len() {
			if _, err = result.Exec(); err != nil {
				result.Close()
				tx.Rollback(ctx)
				t.Fatal("physical encrypted preload failed", err)
			}
		}
		if err = result.Close(); err == nil {
			err = tx.Commit(ctx)
		} else {
			tx.Rollback(ctx)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	var source, receipts, encrypted int
	var databaseBytes int64
	if err = f.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.shadow_events WHERE organization_id=$1),(SELECT count(*) FROM public.event_registry WHERE organization_id=$1),(SELECT count(*) FROM public.shadow_content WHERE organization_id=$1),pg_database_size(current_database())`, f.org).Scan(&source, &receipts, &encrypted, &databaseBytes); err != nil || source != facts || receipts != facts || encrypted != content {
		t.Fatal("physical preload custody failed", source, receipts, encrypted, content, err)
	}
	t.Logf("endurance_preload_complete source_facts=%d replay_receipts=%d encrypted_contents=%d database_bytes=%d fabricated_readmodels=false", source, receipts, encrypted, databaseBytes)
}

func productionEnduranceReaders(t *testing.T, ctx context.Context, f *observabilityFixture, origin, host string, base time.Time, visits, blocked int, start time.Time, seconds int, cancelLoad context.CancelFunc) <-chan struct{} {
	t.Helper()
	const people = 100
	cookies := make([]*http.Cookie, people)
	for n := range people {
		var user string
		if err := f.admin.QueryRow(ctx, `INSERT INTO users(subject,email,display_name) VALUES($1,$2,'Synthetic endurance reader') RETURNING id`, fmt.Sprintf("endurance-reader-%d", n), fmt.Sprintf("endurance-reader-%d@example.test", n)).Scan(&user); err != nil {
			t.Fatal(err)
		}
		token := randomToken()
		if _, err := f.admin.Exec(ctx, `INSERT INTO memberships(organization_id,user_id,role) VALUES($1,$2,'owner');`, f.org, user); err != nil {
			t.Fatal(err)
		}
		if _, err := f.admin.Exec(ctx, `INSERT INTO sessions(token_hash,user_id,organization_id,csrf_token,encrypted_tokens,mfa,expires_at,identity_expires_at) VALUES($1,$2,$3,$4,$5,true,$6,$6)`, hash(token), user, f.org, randomToken(), []byte("synthetic-endurance-session"), time.Now().Add(time.Duration(seconds+600)*time.Second)); err != nil {
			t.Fatal(err)
		}
		cookies[n] = &http.Cookie{Name: cookieName("session"), Value: token}
	}
	paths := []string{"/api/discovery/inventory?limit=25", "/api/detection/candidates", "/api/shadow/conversations?limit=25&count=1&from=" + url.QueryEscape(base.Format(time.RFC3339)) + "&to=" + url.QueryEscape(base.Add(12*time.Hour).Format(time.RFC3339))}
	if seconds >= 180 {
		// Keep the exact historical oracle, and also measure the default live UI.
		path := "/api/shadow/conversations?limit=50&count=1"
		if Edition != "community" {
			path += "&view=browser"
		}
		paths = append(paths, path)
	}
	type job struct {
		actor, route int
		due          time.Time
	}
	type result struct {
		route int
		value productionMixedResult
	}
	jobs := make(chan job, 64)
	results := make(chan result, 64)
	done := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("endurance readers did not stop")
		}
	})
	transport := &http.Transport{MaxIdleConns: 16, MaxIdleConnsPerHost: 16, MaxConnsPerHost: 16}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var workers sync.WaitGroup
	for range 16 {
		workers.Go(func() {
			for work := range jobs {
				item := productionMixedResult{}
				req, err := http.NewRequestWithContext(ctx, "GET", origin+paths[work.route], nil)
				if err == nil {
					req.AddCookie(cookies[work.actor])
					req.Header.Set("Origin", f.a.config.AppURL)
					response, requestErr := client.Do(req)
					if requestErr == nil {
						item.status = response.StatusCode
						raw, readErr := io.ReadAll(io.LimitReader(response.Body, 256*1024+1))
						response.Body.Close()
						var body struct {
							Preparing bool `json:"preparing"`
							Total     *int `json:"total"`
							Items     []struct {
								ID, Family                               string
								Observations, Blocked, Devices, Accounts int
							} `json:"items"`
							Platforms []struct {
								Provider                           string
								Visits, Blocked, Devices, Accounts int
							} `json:"platforms"`
						}
						valid := false
						if readErr == nil && len(raw) <= 256*1024 && json.Unmarshal(raw, &body) == nil {
							if work.route == 2 {
								valid = body.Total != nil && *body.Total == 8000 && len(body.Items) == 25
							} else if work.route == 3 {
								valid = productionEnduranceCurrentConversationsValid(body.Total, len(body.Items), work.due.Sub(start) >= 2*time.Minute)
							}
							for _, row := range body.Items {
								if work.route == 0 && row.ID == host && row.Family == "platform" {
									valid = row.Observations == visits && row.Blocked == blocked && row.Devices == 8000 && row.Accounts == 8000
								}
							}
							for _, row := range body.Platforms {
								if work.route == 1 && row.Provider == host {
									valid = row.Visits == visits && row.Blocked == blocked && row.Devices == 8000 && row.Accounts == 8000
								}
							}
						}
						if !valid {
							// Log only bounded consistency metadata, never response text or identities.
							var failure struct {
								Code string `json:"error"`
							}
							errorCode := "unclassified"
							if len(raw) <= 256*1024 && json.Unmarshal(raw, &failure) == nil {
								switch failure.Code {
								case "storage_not_ready", "readmodel_not_ready", "readmodel_backlog", "read_timeout", "read_capacity", "database_commit_uncertain", "unauthenticated", "api_key_unauthorized", "forbidden", "mfa_required", "rate_limited", "internal_error":
									errorCode = failure.Code
								}
							}
							total := -1
							if body.Total != nil {
								total = *body.Total
							}
							t.Logf("endurance_invalid_body route=%d status=%d error_code=%s total=%d items=%d bytes=%d read_ok=%t steady=%t preparing=%t", work.route, response.StatusCode, errorCode, total, len(body.Items), len(raw), readErr == nil, work.due.Sub(start) >= 2*time.Minute, body.Preparing)
							item.code = "invalid_response"
							if body.Preparing {
								item.code = "readmodel_preparing"
							}
						}
					} else {
						item.code = "client_transport"
					}
				} else {
					item.code = "client_request"
				}
				item.lag = time.Since(work.due)
				results <- result{work.route, item}
			}
		})
	}
	go func() {
		defer close(done)
		defer transport.CloseIdleConnections()
		metrics := make([]productionMixedMetric, len(paths))
		failed := false
		for work := range results {
			metrics[work.route].observe(work.value)
			if !failed && (work.value.status != http.StatusOK || work.value.code != "") {
				failed = true
				t.Errorf("endurance reader failed; cancelling load immediately: route=%d status=%d code=%s", work.route, work.value.status, work.value.code)
				cancelLoad()
				logProductionEndurancePresenceState(t, f)
			}
		}
		for route := range metrics {
			m := &metrics[route]
			t.Logf("endurance_readers route=%d count=%d failures=%d p95_ms=%.3f p99_ms=%.3f", route, m.summary.Count, m.summary.Failures, m.percentile(95), m.percentile(99))
			if m.summary.Count == 0 || m.summary.Failures != 0 || m.summary.ScheduledOverFiveSeconds != 0 || m.percentile(95) >= 2000 || m.percentile(99) >= 5000 {
				t.Errorf("endurance reader route%d failed exactness or latency", route)
			}
		}
	}()
	go func() {
		misses, offered := 0, 0
		for n := 0; n < seconds*10; n++ {
			due := start.Add(time.Duration(n) * 100 * time.Millisecond)
			if !productionMixedWait(ctx, due) {
				break
			}
			offered++
			select {
			case jobs <- job{n % people, n % len(paths), due}:
			default:
				misses++
			}
		}
		close(jobs)
		workers.Wait()
		if offered != seconds*10 || misses != 0 {
			t.Error("endurance reader generator missed its offered workload", offered, misses)
		}
		close(results)
	}()
	return done
}

// Identify the mandatory producer behind a freshness breach without relaxing
// the existing five-second queue or live-data oracles.
func productionEnduranceWatchQueues(t *testing.T, ctx context.Context, f *observabilityFixture, cancelLoad context.CancelFunc, failFast bool) func() {
	t.Helper()
	ctx, stopMonitor := context.WithCancel(ctx)
	done := make(chan struct{})
	stop := func() {
		stopMonitor()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("queue diagnostic did not stop")
		}
	}
	t.Cleanup(stop)
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		peaks := map[string]int64{}
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			check, stop := context.WithTimeout(ctx, 2*time.Second)
			var raw []byte
			err := f.admin.QueryRow(check, `SELECT jsonb_agg(to_jsonb(q)) FROM (
 SELECT family,count(*) pending,greatest(0,coalesce(ceil(extract(epoch FROM clock_timestamp()-min(queued_at))*1000),0))::bigint age_ms,
 max(attempts) attempts,min(queued_at) oldest_queued_at,min(available_at) oldest_available_at,min(bucket_start) oldest_bucket
 FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow' GROUP BY family
 UNION ALL SELECT 'shadow_overview',count(*),greatest(0,coalesce(ceil(extract(epoch FROM clock_timestamp()-min(queued_at))*1000),0))::bigint,
 max(attempts),min(queued_at),min(available_at),min(bucket_start) FROM public.readmodel_shadow_overview_work WHERE organization_id=$1
 UNION ALL SELECT 'discovery_current',count(*),greatest(0,coalesce(ceil(extract(epoch FROM clock_timestamp()-min(queued_at))*1000),0))::bigint,
 max(attempts),min(queued_at),min(available_at),min(bucket_start) FROM public.readmodel_discovery_current_work WHERE organization_id=$1) q`, f.org).Scan(&raw)
			stop()
			if ctx.Err() != nil {
				return
			}
			var rows []struct {
				Family string `json:"family"`
				Age    int64  `json:"age_ms"`
			}
			if err != nil || len(raw) > 16384 || json.Unmarshal(raw, &rows) != nil {
				t.Error("bounded queue diagnostic failed")
				cancelLoad()
				return
			}
			for _, row := range rows {
				if row.Age >= 4000 && row.Age > peaks[row.Family]+1000 {
					peaks[row.Family] = row.Age
					t.Logf("endurance_queue_peak=%s", raw)
				}
				if failFast && row.Age >= 5000 {
					t.Errorf("endurance queue freshness breached; cancelling load: family=%s age_ms=%d", row.Family, row.Age)
					cancelLoad()
					return
				}
			}
		}
	}()
	return stop
}

// A short source-level SQL diagnostic, not an endurance/capacity qualification.
// The large commercial profile also builds its initial publication with the
// shipped worker before exercising the browser console's retained-group view.
func TestProductionConversationsSQLProbe(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_SQL_PROBE") != "1" {
		t.Skip("requires the isolated SQL diagnostic fixture")
	}
	facts, budget := 128000, 2*time.Minute
	switch os.Getenv("MILVAGO_PRODUCTION_SQL_PROBE_FACTS") {
	case "", "128000":
	case "512000":
		facts, budget = 512000, 12*time.Minute
	case "4096000":
		facts, budget = 4096000, 60*time.Minute
	default:
		t.Fatal("unsupported bounded SQL probe size")
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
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
	withPublication := facts >= 512000 && Edition != "community"
	if withPublication {
		if os.Getenv("MILVAGO_PRODUCTION_REAL_PROJECTOR") != "1" {
			t.Fatal("the browser probe requires the shipped projector")
		}
		startProductionProjectors(t, f)
	}
	productionEndurancePreload(t, ctx, f, devices, host, base, facts)
	if withPublication {
		awaitProductionConversationPublication(t, ctx, f)
	}
	var covering bool
	if err := f.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
 WHERE i.indrelid='public.shadow_events'::regclass AND c.relname='shadow_events_conversation_scope_headers' AND i.indisvalid AND i.indisready)`).Scan(&covering); err != nil || !covering {
		t.Fatal("partitioned conversation covering index is not prepared", covering, err)
	}
	// A bulk-loaded diagnostic has no maintenance worker. Sample its physical
	// leaf explicitly as well as the parent, using the shipped bounded helper.
	rows, err := f.admin.Query(ctx, `SELECT n.nspname,c.relname FROM pg_partition_tree('public.shadow_events') p
 JOIN pg_class c ON c.oid=p.relid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE p.isleaf AND pg_relation_size(c.oid)>0`)
	if err != nil {
		t.Fatal(err)
	}
	type statisticsTarget struct{ schema, name string }
	targets, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (statisticsTarget, error) {
		var target statisticsTarget
		err := row.Scan(&target.schema, &target.name)
		return target, err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range targets {
		if err := analyzeTemporalRelation(ctx, f.admin, target.schema, target.name); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.admin.Exec(ctx, `ANALYZE (BUFFER_USAGE_LIMIT '8MB') public.devices`); err != nil {
		t.Fatal(err)
	}
	if err := analyzeTemporalRelation(ctx, f.admin, "public", "shadow_events"); err != nil {
		t.Fatal(err)
	}
	trace, restoreTrace := traceProductionConversationsFixture(t, f)
	defer restoreTrace()
	if err := f.a.OpenServingPools(ctx); err != nil {
		t.Fatal(err)
	}
	defer f.a.CloseServingPools()
	var queryMu sync.Mutex
	var query *dataReadTraceEntry
	// This authenticated diagnostic route exists only in the test process. It
	// explains the captured list under the same authorization/privacy wrapper.
	installProductionConversationsSQLPlan(f, func(_ string) *dataReadTraceEntry {
		queryMu.Lock()
		defer queryMu.Unlock()
		return query
	})
	server := httptest.NewServer(f.a.Handler())
	defer server.Close()
	resetProductionPhysicalSQLProfile(t, ctx)
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	probe := func(label, path, prefix string, size int) {
		failed := false
		for n := 0; n < 4; n++ {
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			request.AddCookie(f.owner)
			request.Header.Set("Origin", f.a.config.AppURL)
			started := time.Now()
			response, err := client.Do(request)
			if err != nil {
				t.Errorf("SQL probe %s transport failed: %v", label, err)
				failed = true
				break
			}
			raw, err := io.ReadAll(io.LimitReader(response.Body, 256*1024+1))
			response.Body.Close()
			var body struct {
				Total *int              `json:"total"`
				Items []json.RawMessage `json:"items"`
				Error string            `json:"error"`
			}
			decodeErr := json.Unmarshal(raw, &body)
			t.Logf("sql_probe label=%s request=%d status=%d elapsed_ms=%.3f", label, n, response.StatusCode, float64(time.Since(started).Microseconds())/1000)
			if err != nil || len(raw) > 256*1024 || response.StatusCode != http.StatusOK || decodeErr != nil || body.Total == nil || *body.Total != 8000 || len(body.Items) != size {
				t.Errorf("SQL probe %s did not return the exact named-thread list: status=%d items=%d error=%s read_error=%v", label, response.StatusCode, len(body.Items), body.Error, err)
				failed = true
				break
			}
		}
		var captured *dataReadTraceEntry
		until := time.Now().Add(2 * time.Second)
		for captured == nil {
			trace.Lock()
			for _, entry := range trace.queries {
				if strings.HasPrefix(entry.sql, prefix) {
					captured = entry
				}
			}
			trace.Unlock()
			if captured != nil || time.Now().After(until) || !productionMixedWait(ctx, time.Now().Add(20*time.Millisecond)) {
				break
			}
		}
		if captured == nil {
			t.Errorf("SQL probe %s query was not traced", label)
			return
		}
		queryMu.Lock()
		query = captured
		queryMu.Unlock()
		planPath := "/api/conversation-sql-probe-plan"
		if failed {
			planPath += "?plan_only=1"
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+planPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(f.owner)
		request.Header.Set("Origin", f.a.config.AppURL)
		response, err := client.Do(request)
		if err != nil {
			t.Errorf("SQL probe %s plan request failed: %v", label, err)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(response.Body, 256*1024+1))
		response.Body.Close()
		if err != nil || len(raw) > 256*1024 || response.StatusCode != http.StatusOK {
			t.Errorf("bounded authenticated SQL plan %s failed: status=%d read_error=%v", label, response.StatusCode, err)
			return
		}
		t.Logf("sql_probe_plan label=%s summary=%s", label, raw)
	}
	period := "&from=" + url.QueryEscape(base.Format(time.RFC3339)) + "&to=" + url.QueryEscape(base.Add(12*time.Hour).Format(time.RFC3339))
	probe("period", "/api/shadow/conversations?limit=25&count=1"+period, "WITH compact_candidate_groups", 25)
	if withPublication {
		probe("browser", "/api/shadow/conversations?view=browser&limit=50&count=1"+period, "WITH candidate_events", 50)
	} else if Edition != "community" {
		t.Log("sql_probe_browser_not_measured initial_publication_not_built_in_small_profile=true")
	}
}

func awaitProductionConversationPublication(t *testing.T, ctx context.Context, f *observabilityFixture) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Minute)
	defer cancel()
	logged := time.Now()
	for {
		pending, err := readProductionProjectorQueueCount(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		ready := false
		if pending == 0 {
			routesReady := false
			tx, err := tenantTx(ctx, f.admin, f.org)
			if err != nil {
				t.Fatal(err)
			}
			err = pinConversationGlobalSource(ctx, tx, f.org)
			if err == nil {
				_, err = tx.Exec(ctx, `SELECT public.require_conversation_global_read_coverage($1)`, f.org)
			}
			if err == nil {
				err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_conversation_routes_coverage c
 WHERE c.organization_id=$1 AND c.covered_from<=date_trunc('day',public.conversation_retained_after(),'UTC')
 AND c.covered_to>=date_trunc('day',statement_timestamp(),'UTC')+interval '24 hours')`, f.org).Scan(&routesReady)
			}
			rollbackReadmodelWork(tx)
			ready = err == nil && routesReady
			var failure *pgconn.PgError
			if err != nil && (!errors.As(err, &failure) || failure.Code != "55000" || failure.ConstraintName != "milvago_conversation_global_coverage") {
				t.Fatal("browser probe publication readiness failed", err)
			}
		}
		if ready {
			break
		}
		if time.Since(logged) >= 30*time.Second {
			t.Logf("sql_probe_initial_publication_wait pending=%d", pending)
			logged = time.Now()
		}
		if !productionMixedWait(ctx, time.Now().Add(time.Second)) {
			t.Fatal("browser probe initial publication did not finish")
		}
	}
	t.Log("sql_probe_initial_publication_ready real_worker=true fabricated_readmodels=false")
}

func TestProductionEnduranceQueueWatchStopsBeforeOfflineAudit(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := initializeProductionReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if f.admin.Config().MaxConns != 1 {
		t.Fatal("regression requires the existing single administrator connection")
	}
	before := f.admin.Stat().AcquireCount()
	stopWatch := productionEnduranceWatchQueues(t, ctx, f, cancel, true)
	defer stopWatch()
	// Verify that the real guard has acquired its connection before stopping it.
	ready, stopReady := context.WithTimeout(ctx, 5*time.Second)
	defer stopReady()
	for f.admin.Stat().AcquireCount() == before {
		if !productionMixedWait(ready, time.Now().Add(10*time.Millisecond)) {
			t.Fatal("live queue watcher did not execute")
		}
	}
	var stopped sync.WaitGroup
	for range 2 {
		stopped.Go(stopWatch)
	}
	stopped.Wait()
	if ctx.Err() != nil {
		t.Fatal("stopping the queue watcher canceled the audit parent")
	}
	held, err := f.admin.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer held.Release()
		canceledBefore := f.admin.Stat().CanceledAcquireCount()
		acquiredBefore := f.admin.Stat().AcquireCount()
		t.Log("offline_monitor_control_begin hold_ms=4000 single_admin_connection=true")
		time.Sleep(4 * time.Second)
		canceled := f.admin.Stat().CanceledAcquireCount() - canceledBefore
		acquired := f.admin.Stat().AcquireCount() - acquiredBefore
		t.Logf("offline_monitor_control_end canceled_acquires=%d extra_acquires=%d audit_canceled=%t", canceled, acquired, ctx.Err() != nil)
		if canceled != 0 || acquired != 0 || ctx.Err() != nil {
			t.Error("offline monitor retained the live guard and canceled the audit")
		}
	}()
	if ctx.Err() == nil {
		var one int
		if err := f.admin.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
			t.Fatal("administrator connection was not usable after the offline scan", err)
		}
	}
}
