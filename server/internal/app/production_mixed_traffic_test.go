package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestProductionMixedTraffic(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_MIXED_LOAD") != "1" {
		t.Skip("requires bounded isolated mixed-fleet qualification")
	}
	f, credentials, deviceIDs := newProductionFleetFixture(t)
	ctx := context.Background()
	withOutbox := os.Getenv("MILVAGO_PRODUCTION_OUTBOX_SAMPLE") == "1"
	withWorker := os.Getenv("MILVAGO_PRODUCTION_PRESENCE_WORKER") == "1"
	withRuntime := os.Getenv("MILVAGO_PRODUCTION_REAL_PROJECTOR") == "1"
	withHealth := os.Getenv("MILVAGO_PRODUCTION_MIXED_HEALTH") == "1"
	if withHealth && (!withWorker || !withOutbox || !withRuntime) {
		t.Fatal("mixed health traffic requires the actual durable publishers")
	}
	if withWorker && !withOutbox {
		t.Fatal("live projector traffic requires its durable producer")
	}
	if withOutbox && !withRuntime {
		installReadmodelOutboxFixture(t, &projectionFixture{observabilityFixture: f})
	}
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := f.a.effectiveShadow(ctx, tx, f.org, deviceIDs[0])
	tx.Rollback(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var catalogue int64
	if err = f.admin.QueryRow(ctx, `SELECT max(revision) FROM detection_catalogs`).Scan(&catalogue); err != nil {
		t.Fatal(err)
	}
	var projectors *productionProjectors
	presenceProvider := ""
	if withHealth {
		// Health uses the current binding-aware protocol. Install it before any
		// consumer starts, rather than measuring the legacy shadow-only fixture.
		if _, err = f.admin.Exec(ctx, `UPDATE public.settings SET retention_days=30 WHERE organization_id=$1`, f.org); err != nil {
			t.Fatal(err)
		}
		if err = initializeProductionReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal(err)
		}
	}
	if withWorker {
		presenceProvider = productionPresenceProvider(t, f, catalogue)
		projectors = startProductionProjectors(t, f)
	}
	if withHealth {
		startProductionMixedHealthWorker(t, f)
	}
	if err = f.a.OpenServingPools(ctx); err != nil {
		t.Fatal(err)
	}
	defer f.a.CloseServingPools()
	server := httptest.NewServer(f.a.Handler())
	defer server.Close()
	phaseTicks := 500
	if os.Getenv("MILVAGO_PRODUCTION_MIXED_SUSTAINED") == "1" {
		phaseTicks = 1500
	}
	businessOffered := runProductionMixedFleetTraffic(t, ctx, f, credentials, server.URL, productionMixedOptions{
		PhaseTicks: phaseTicks, WithOutbox: withOutbox, WithWorker: withWorker,
		PresenceProvider: presenceProvider, Catalogue: catalogue, ShadowRevision: settings.Revision,
		Projection:        projectors,
		WithConversations: os.Getenv("MILVAGO_PRODUCTION_MIXED_CONVERSATIONS") == "1",
		WithHealth:        withHealth, PeakOnly: os.Getenv("MILVAGO_PRODUCTION_MIXED_PEAK") == "1",
	})
	if projectors != nil {
		reconcileProductionProjectors(t, f, projectors, businessOffered)
	}
	if os.Getenv("MILVAGO_PRODUCTION_MIXED_CONVERSATIONS") == "1" {
		assertProductionConversationCustody(t, ctx, f, businessOffered/2)
	}
}

type productionMixedOptions struct {
	Projection                      *productionProjectors
	PhaseTicks                      int
	StartedAt                       time.Time
	ExistingFacts, ExistingReceipts int
	WithOutbox, WithWorker          bool
	WithConversations               bool
	WithHealth, PeakOnly            bool
	SeparateHealth, AgentControls   bool
	SustainedRate, HealthRounds     int
	ExistingHealth                  int
	AcknowledgedDevices             []string
	CancelLoad                      context.CancelFunc
	PresenceProvider                string
	Catalogue, ShadowRevision       int64
}

// Reuse the exact offered-load and custody oracle with an already prepared
// physical history. A supplied start synchronizes console and device arrivals.
func runProductionMixedFleetTraffic(t *testing.T, ctx context.Context, f *observabilityFixture, credentials []string, origin string, options productionMixedOptions) int {
	t.Helper()
	phaseTicks := options.PhaseTicks
	heartbeatBody := productionMixedHeartbeatBody(t)
	if phaseTicks < 1 || phaseTicks > productionMixedMaxPhaseTicks || len(credentials) != 8000 ||
		(options.SustainedRate != 0 && options.SustainedRate != 278) ||
		(options.HealthRounds != 0 && options.HealthRounds != 6 && options.HealthRounds != 36) || options.ExistingHealth < 0 {
		t.Fatal("invalid bounded mixed-fleet fixture")
	}
	if options.WithConversations && (!options.WithWorker || !options.WithOutbox) {
		t.Fatal("mixed conversation qualification requires its durable publisher")
	}
	acknowledgementClock := len(options.AcknowledgedDevices) != 0
	if acknowledgementClock && (len(options.AcknowledgedDevices) != 8000 || options.Projection == nil || !options.Projection.runtime || !options.WithWorker || options.CancelLoad == nil) {
		t.Fatal("acknowledgement-clock qualification requires the real fleet and publisher")
	}
	if (options.SeparateHealth && !options.WithHealth) || (options.AgentControls && (!options.SeparateHealth || options.healthRounds() != 6 || options.ShadowRevision < 0 || options.Catalogue < 0)) {
		t.Fatal("independent client traffic requires the actual health and control schedule")
	}
	withOutbox, withWorker := options.WithOutbox, options.WithWorker
	presenceProvider, catalogue := options.PresenceProvider, options.Catalogue
	const connections = 128
	// A device in backoff holds no network connection. Keep capacity for two
	// retry waves without blocking unrelated devices behind their timers.
	const clientWorkers = 3 * connections
	var clientTimings productionClientTimings
	poolTimings := func() map[string]map[string]int64 {
		result := make(map[string]map[string]int64, 5)
		for name, pool := range map[string]*pgxpool.Pool{"control": f.a.db, "ingest": f.a.eventDatabase(), "read": f.a.consoleDatabase()} {
			if pool == nil {
				continue
			}
			stat := pool.Stat()
			result[name] = map[string]int64{"acquired": int64(stat.AcquiredConns()), "idle": int64(stat.IdleConns()), "total": int64(stat.TotalConns()), "maximum": int64(stat.MaxConns()), "acquire_count": stat.AcquireCount(), "empty_acquire_count": stat.EmptyAcquireCount(), "canceled_acquire_count": stat.CanceledAcquireCount(), "acquire_ms": stat.AcquireDuration().Milliseconds()}
		}
		for name, technical := range map[string]bool{"http_business": false, "http_technical": true} {
			stat := f.a.ingestAdmission.httpSnapshot(technical)
			result[name] = map[string]int64{"active": int64(stat.Active), "waiting": int64(stat.Waiting), "maximum": int64(stat.Limit), "waiting_maximum": int64(stat.WaitingLimit), "queued": int64(stat.Waited), "rejected": int64(stat.Rejected), "wait_timeouts": int64(stat.TimedOut)}
		}
		groups := map[string]*deviceRateBatcher{"admission_groups": f.a.deviceRates}
		if f.a.heartbeatGroups != nil {
			groups["heartbeat_groups"] = f.a.heartbeatGroups.dispatch
		}
		for name, group := range groups {
			if group != nil {
				result[name] = map[string]int64{"active": group.active.Load(), "pending": int64(len(group.queue)), "sql_groups": int64(group.batches.Load()), "requests": int64(group.requests.Load()), "overload": int64(group.overload.Load())}
			}
		}
		return result
	}
	transport := &http.Transport{MaxIdleConns: connections, MaxIdleConnsPerHost: connections, MaxConnsPerHost: connections}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	type job = productionMixedJob
	// Retain offered traffic during a brief startup/retry burst. Every queued
	// request still reports its delay from the original scheduled arrival.
	jobs := newProductionMixedAgentQueue()
	t.Logf("mixed_clients workers=%d max_http_connections=%d max_buffered_requests=%d", clientWorkers, connections, cap(jobs.credits))
	results := make(chan productionMixedResult, 4096)
	collected := make(chan productionMixedReport, 1)
	go func() {
		collected <- collectProductionMixedResults(results, time.Minute, func(report productionMixedReport) {
			raw, _ := json.Marshal(report)
			t.Logf("mixed_progress=%s", raw)
			timingRaw, _ := json.Marshal(clientTimings.snapshot())
			t.Logf("mixed_client_timings=%s", timingRaw)
			poolRaw, _ := json.Marshal(poolTimings())
			t.Logf("mixed_pool_timings=%s", poolRaw)
			if options.CancelLoad != nil && report.failedProtocolObservation() {
				options.CancelLoad()
			}
		})
	}()
	var policyMinimum, catalogueMinimum [8000]atomic.Int64
	var controlPublic ed25519.PublicKey
	if options.AgentControls {
		controlPublic = f.a.policyKey(f.org).Public().(ed25519.PublicKey)
		for i := range policyMinimum {
			policyMinimum[i].Store(options.ShadowRevision)
			catalogueMinimum[i].Store(options.Catalogue)
		}
	}
	var workers sync.WaitGroup
	for range clientWorkers {
		workers.Go(func() {
			for work := range jobs.ready {
				jobs.started()
				func() {
					defer jobs.complete(work.device)
					clientTimings.dispatch(work.phase, work.due)
					method, path := "POST", "/v2/heartbeat"
					body := heartbeatBody
					id, healthID := "", ""
					presence := false
					item := productionMixedResult{phase: work.phase, business: work.business, health: work.health, healthOnly: work.healthOnly, control: work.control}
					if work.health {
						var err error
						if work.healthOnly {
							body, healthID, err = productionAgentHealthOnlyBody(work.index, work.due, catalogue)
						} else {
							body, healthID, err = productionMixedHealthHeartbeatBody(work.index, work.due, catalogue)
						}
						if err != nil {
							item.code, item.lag = "client_request", time.Since(work.due)
							results <- item
							return
						}
					}
					if work.business {
						path = "/v2/events"
						id = fmt.Sprintf("e1000000-0000-4000-8000-%012d", work.index)
						event := V2Event{ID: id, OccurredAt: work.due.UTC(), Kind: "prompt", Provider: "chatgpt.com", Source: "browser", Tool: "chrome", Action: "observed", Characters: 23, Labels: []string{}, PolicyRevision: options.ShadowRevision, CatalogRevision: &catalogue, Detector: "network"}
						presence = work.index%2 == 0
						if options.SustainedRate == 278 {
							presence = productionEndurancePresence(work.index)
						}
						if withWorker && presence {
							event.Kind, event.Provider, event.Detector, event.Characters = "navigation", presenceProvider, "presence", 0
						} else if options.WithConversations {
							event.ConversationID = fmt.Sprintf("synthetic-mixed-thread-%d", work.device)
							event.CorrelationID = fmt.Sprintf("synthetic-mixed-correlation-%d", work.index)
						}
						body, _ = json.Marshal(map[string]any{"events": []V2Event{event}})
					}
					if work.control != productionAgentNoControl {
						method, body = "GET", nil
						switch work.control {
						case productionAgentPolicy:
							path = "/v4/policy"
						case productionAgentCatalogue:
							path = "/v3/detection-catalog"
						default:
							item.code, item.lag = "client_request", time.Since(work.due)
							results <- item
							return
						}
					}
					for attempt := 0; attempt < 3; attempt++ {
						r, err := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(body))
						if err != nil {
							item.code = "client_request"
							break
						}
						r.Header.Set("Authorization", "Bearer "+credentials[work.device])
						if method == "POST" {
							r.Header.Set("Content-Type", "application/json")
						}
						if work.control == productionAgentPolicy {
							r.Header.Set("X-Milvago-Native-Services", "1")
						}
						traceCtx, finishTiming := clientTimings.trace(r.Context(), work.phase)
						response, err := client.Do(r.WithContext(traceCtx))
						if err != nil {
							finishTiming()
							item.code = "client_transport"
							break
						}
						item.status = response.StatusCode
						limit := productionAgentResponseLimit(work.control)
						raw, readErr := io.ReadAll(io.LimitReader(response.Body, limit+1))
						response.Body.Close()
						finishTiming()
						if readErr != nil || int64(len(raw)) > limit {
							item.code = "invalid_response"
							break
						}
						if work.control != productionAgentNoControl && item.status == http.StatusOK {
							minimum := &policyMinimum[work.device]
							if work.control == productionAgentCatalogue {
								minimum = &catalogueMinimum[work.device]
							}
							revision, valid := productionAgentControlReply(raw, work.control, controlPublic, minimum.Load(), time.Now())
							for valid {
								previous := minimum.Load()
								if revision < previous {
									valid = false
									break
								}
								if minimum.CompareAndSwap(previous, revision) {
									break
								}
							}
							if !valid {
								item.code = "invalid_acknowledgement"
							}
							break
						}
						var message struct {
							Error    string   `json:"error"`
							OK       bool     `json:"ok"`
							Accepted []string `json:"accepted_ids"`
							Health   []string `json:"accepted_health_ids"`
						}
						if json.Unmarshal(raw, &message) != nil {
							item.code = "invalid_response"
							break
						}
						item.code = message.Error
						if work.control == productionAgentNoControl && item.status == 503 && message.Error == "ingest_busy" && attempt < 2 {
							if response.Header.Get("Retry-After") != "2" {
								item.code = "missing_retry_delay"
								break
							}
							item.retries++
							if !productionMixedWait(ctx, time.Now().Add(2*time.Second)) {
								item.code = "client_cancelled"
								break
							}
							continue
						}
						if item.status == 200 && ((!work.business && !message.OK) || (work.business && (len(message.Accepted) != 1 || message.Accepted[0] != id))) {
							item.code = "invalid_acknowledgement"
						}
						if item.status == 200 && work.health && (len(message.Health) != 1 || message.Health[0] != healthID) {
							item.code = "invalid_health_acknowledgement"
						}
						break
					}
					if acknowledgementClock {
						options.Projection.visibility.acknowledgeResult(item, options.AcknowledgedDevices[work.device], id, time.Now(), work.business && withWorker && presence)
					}
					item.lag = time.Since(work.due)
					results <- item
				}()
			}
		})
	}
	started := options.StartedAt
	if started.IsZero() {
		started = time.Now()
	}
	if options.Projection != nil && options.Projection.runtime {
		startProductionProjectionVisibility(t, f, options.Projection, started, presenceProvider, origin, acknowledgementClock, options.CancelLoad)
	}
	misses, businessOffered := 0, 0
	var healthOffered [2]int
	var controlOffered [2][2]int
	var maxDispatchLag time.Duration
	for tick := 0; tick < phaseTicks*2; tick++ {
		phase := tick / phaseTicks
		due := started.Add(time.Duration(tick) * 10 * time.Millisecond)
		if !productionMixedWait(ctx, due) {
			break
		}
		maxDispatchLag = max(maxDispatchLag, time.Since(due))
		for n := range 16 {
			index := tick*16 + n
			cycle, count := productionMixedTechnicalCycle(index, phase, due, options)
			for _, work := range cycle[:count] {
				if work.health {
					healthOffered[phase]++
				}
				if work.control != productionAgentNoControl {
					controlOffered[phase][work.control-1]++
				}
				if !jobs.offer(work) {
					misses++
				}
			}
		}
		rate := options.businessRate(phase)
		localTick := tick % phaseTicks
		for n := (localTick * rate) / 100; n < ((localTick+1)*rate)/100; n++ {
			work := job{phase: phase, device: businessOffered % 8000, index: businessOffered, business: true, due: due}
			businessOffered++
			if !jobs.offer(work) {
				misses++
			}
		}
	}
	jobs.close()
	workers.Wait()
	close(results)
	report := <-collected
	byClass, codes := report.Classes, report.Errors
	clientTimingReport := clientTimings.snapshot()
	timingRaw, _ := json.Marshal(clientTimingReport)
	t.Logf("mixed_client_timings_final=%s", timingRaw)
	poolRaw, _ := json.Marshal(poolTimings())
	t.Logf("mixed_pool_timings_final=%s", poolRaw)
	if clientTimingReport.Invalid != 0 {
		t.Error("client timing evidence contained invalid observations", clientTimingReport.Invalid)
	}
	if options.Projection != nil && options.Projection.visibility != nil {
		options.Projection.visibility.admission(report)
	}
	var stored, receipts, seen int
	if err := f.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM shadow_events WHERE organization_id=$1),(SELECT count(*) FROM event_registry WHERE organization_id=$1),(SELECT count(*) FROM devices WHERE organization_id=$1 AND last_seen IS NOT NULL)`, f.org).Scan(&stored, &receipts, &seen); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"outbox_prototype_installed": withOutbox, "devices": 8000, "heartbeat_offered": phaseTicks * 32, "health_offered": healthOffered, "health_classes": report.Health, "separate_health_requests": options.SeparateHealth, "control_offered": controlOffered, "control_classes": report.Controls, "business_offered": businessOffered, "business_rates_per_second": []int{options.businessRate(0), options.businessRate(1)}, "generator_misses": misses, "max_dispatch_lag_ms": float64(maxDispatchLag) / float64(time.Millisecond), "stored_facts": stored, "existing_facts": options.ExistingFacts, "replay_receipts": receipts, "existing_receipts": options.ExistingReceipts, "devices_seen": seen, "classes": byClass, "errors": codes, "latency_bucket_width_ms": 1, "latency_quantiles": "conservative_upper_bounds", "max_buffered_results": cap(results), "traffic_completed": ctx.Err() == nil})
	t.Logf("mixed_snapshot=%s", raw)
	if admissions := f.a.deviceRates; admissions != nil {
		t.Logf("mixed_device_admission sql_groups=%d individual_checks=%d failed_groups=%d queue_overload=%d active=%d pending=%d",
			admissions.batches.Load(), admissions.requests.Load(), admissions.failures.Load(), admissions.overload.Load(), admissions.active.Load(), len(admissions.queue))
	}
	if groups := f.a.heartbeatGroups; groups != nil {
		b := groups.dispatch
		t.Logf("mixed_heartbeat_groups sql_groups=%d individual_heartbeats=%d failed_groups=%d queue_overload=%d active=%d pending=%d",
			b.batches.Load(), b.requests.Load(), b.failures.Load(), b.overload.Load(), b.active.Load(), len(b.queue))
	}
	if ctx.Err() != nil || report.Invalid != 0 || misses != 0 || maxDispatchLag > 100*time.Millisecond || stored-options.ExistingFacts != businessOffered || receipts-options.ExistingReceipts != businessOffered || seen != 8000 {
		t.Error("mixed fleet missed its traffic or custody target")
	}
	for class, s := range byClass {
		expected := phaseTicks * 16
		if class == "phase0_business" {
			expected = phaseTicks * options.businessRate(0) / 100
		} else if class == "phase1_business" {
			expected = phaseTicks * options.businessRate(1) / 100
		}
		if s.Count != expected {
			t.Errorf("%s completed %d requests, expected %d", class, s.Count, expected)
		}
		if s.Failures != 0 {
			t.Errorf("%s failed %d requests or acknowledgements", class, s.Failures)
		}
		if !acknowledgementClock && (s.ScheduledOverFiveSeconds != 0 || s.P95MS >= 2000 || s.P99MS >= 5000) {
			t.Errorf("%s exceeded latency targets: p95=%.3fms p99=%.3fms", class, s.P95MS, s.P99MS)
		}
	}
	if options.AgentControls {
		for phase := range 2 {
			for _, kind := range []int{productionAgentPolicy, productionAgentCatalogue} {
				want := productionAgentControlCount(phaseTicks*16*(phase+1), kind) - productionAgentControlCount(phaseTicks*16*phase, kind)
				label := fmt.Sprintf("phase%d_%s", phase, productionAgentControlName(kind))
				s := report.Controls[label]
				if controlOffered[phase][kind-1] != want || s.Count != want || s.Failures != 0 {
					t.Errorf("%s control traffic count or response validation failed: offered=%d completed=%d failures=%d expected=%d", label, controlOffered[phase][kind-1], s.Count, s.Failures, want)
				}
			}
		}
	}
	if options.SeparateHealth && !report.SeparateHealth {
		t.Error("independent health HTTP measurements were not retained")
	}
	if options.WithHealth {
		if len(report.Health) != 2 || healthOffered[0] != productionEnduranceHealthCount(phaseTicks*16, options.healthRounds()) || healthOffered[0]+healthOffered[1] != productionEnduranceHealthCount(phaseTicks*32, options.healthRounds()) {
			t.Error("mixed health schedule missed its fleet rotation")
		}
		for phase, expected := range healthOffered {
			s := report.Health[fmt.Sprintf("phase%d_health", phase)]
			if s.Count != expected || s.Failures != 0 || (!acknowledgementClock && (s.ScheduledOverFiveSeconds != 0 || s.P95MS >= 2000 || s.P99MS >= 5000)) {
				t.Errorf("health phase%d missed acknowledgements or latency targets: %+v expected=%d", phase, s, expected)
			}
		}
		assertProductionMixedHealthCustody(t, ctx, f, options.ExistingHealth+healthOffered[0]+healthOffered[1])
	}
	return businessOffered
}

func productionMixedBusinessRate(peakOnly bool, phase int) int {
	if peakOnly || phase == 1 {
		return 835
	}
	return 278
}

func assertProductionConversationCustody(t *testing.T, ctx context.Context, f *observabilityFixture, want int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	source, mismatches, err := readProductionConversationCustody(ctx, f)
	if err != nil || source != want || mismatches != 0 {
		t.Fatal("mixed conversation directory lost acknowledged source minima", source, want, mismatches, err)
	}
	t.Logf("mixed_conversations source_minima=%d directory_mismatches=%d", source, mismatches)
}

func readProductionConversationCustody(ctx context.Context, f *observabilityFixture) (source, mismatches int, err error) {
	tx, err := productionObservationTx(ctx, f)
	if err != nil {
		return
	}
	defer rollbackReadmodelWork(tx)
	err = tx.QueryRow(ctx, `WITH expected AS MATERIALIZED (
 SELECT device_id,date_trunc('hour',occurred_at,'UTC') AS bucket_start,source,tool,provider,correlation_id,min(conversation_id) AS minimum
 FROM public.shadow_events WHERE organization_id=$1 AND correlation_id<>''
 AND correlation_id LIKE 'synthetic-mixed-correlation-%' AND conversation_id<>''
 GROUP BY device_id,date_trunc('hour',occurred_at,'UTC'),source,tool,provider,correlation_id),
 actual AS MATERIALIZED (
 SELECT device_id,bucket_start,source,tool,provider,correlation_id,conversation_id AS minimum
 FROM public.readmodel_conversation_correlations WHERE organization_id=$1 AND correlation_id LIKE 'synthetic-mixed-correlation-%')
 SELECT count(*) FILTER(WHERE e.device_id IS NOT NULL)::integer,
 count(*) FILTER(WHERE e.minimum IS DISTINCT FROM a.minimum)::integer
 FROM expected e FULL JOIN actual a USING(device_id,bucket_start,source,tool,provider,correlation_id)`, f.org).Scan(&source, &mismatches)
	return
}
