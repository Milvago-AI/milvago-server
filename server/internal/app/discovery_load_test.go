package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A failed backend must end a measured run instead of producing fast error
// responses for the rest of its scheduled duration.
type discoveryLoadAbort struct {
	once sync.Once
	done chan struct{}
}

func newDiscoveryLoadAbort() *discoveryLoadAbort {
	return &discoveryLoadAbort{done: make(chan struct{})}
}

func (a *discoveryLoadAbort) fail() bool {
	first := false
	a.once.Do(func() { first = true; close(a.done) })
	return first
}

func (a *discoveryLoadAbort) waitUntil(offered time.Time) bool {
	if delay := time.Until(offered); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-a.done:
			return false
		case <-timer.C:
		}
	}
	select {
	case <-a.done:
		return false
	default:
		return true
	}
}

func TestDiscoveryLoadAbortStopsWaitingAndConcurrentFailures(t *testing.T) {
	abort := newDiscoveryLoadAbort()
	defer abort.fail()
	if !abort.waitUntil(time.Now().Add(-time.Second)) {
		t.Fatal("healthy arrival was lost")
	}
	result := make(chan bool, 1)
	go func() { result <- abort.waitUntil(time.Now().Add(time.Hour)) }()
	winners := make(chan bool, 64)
	var clients sync.WaitGroup
	for range 64 {
		clients.Add(1)
		go func() { defer clients.Done(); winners <- abort.fail() }()
	}
	clients.Wait()
	close(winners)
	count := 0
	for first := range winners {
		if first {
			count++
		}
	}
	if count != 1 || abort.waitUntil(time.Now().Add(-time.Second)) {
		t.Fatal("failed workload accepted a new arrival or multiple first failures")
	}
	select {
	case accepted := <-result:
		if accepted {
			t.Fatal("failure did not interrupt the waiting generator")
		}
	case <-time.After(time.Second):
		t.Fatal("failed workload retained a waiting generator")
	}
}

// This bounded smoke profile measures the real HTTP handler, WASM validator,
// authorization and PostgreSQL commit. It is deliberately separate from the
// reference-hardware qualification. Long endurance is deliberately out of scope.
func TestDiscoveryLoadSmoke(t *testing.T) {
	runDiscoveryLoadSmoke(t, 1000, 100, false)
}

// Ten thousand identities, not agents. Keep the object/history volume bounded
// for the single development host while exercising each device's policy path.
func TestDiscoveryLoadFleetSmoke(t *testing.T) {
	runDiscoveryLoadSmoke(t, 10000, 10, false)
}

// Start at the volume reached by the peak, so a short smoke also exercises
// the expensive refresh before spending fifteen minutes on the measured run.
func TestDiscoveryLoadFleetDenseSmoke(t *testing.T) {
	runDiscoveryLoadSmoke(t, 10000, 100, false)
}

// A fifteen-minute x3 peak on the bounded local fixture. This measures a longer
// resource sample, without claiming the separate reference-hardware profile.
func TestDiscoveryLoadFleetPeak(t *testing.T) {
	if os.Getenv("MILVAGO_DISCOVERY_PEAK_15M") != "1" {
		t.Skip("requires the explicit fifteen-minute isolated peak fixture")
	}
	runDiscoveryLoadProfile(t, 10000, 10, false, nil, 900)
}

func TestDiscoveryLoadFleetHistoricalSmoke(t *testing.T) {
	runDiscoveryHistoricalWorkload(t, 20)
}

func TestDiscoveryLoadFleetHistoricalPeak(t *testing.T) {
	if os.Getenv("MILVAGO_DISCOVERY_PEAK_15M") != "1" {
		t.Skip("requires the explicit fifteen-minute isolated peak fixture")
	}
	runDiscoveryHistoricalWorkload(t, 900)
}

func runDiscoveryHistoricalWorkload(t *testing.T, peakSeconds int) {
	if os.Getenv("MILVAGO_DISCOVERY_HISTORY_10M") != "1" {
		t.Skip("requires the explicit ten-million-event isolated history fixture")
	}
	// Keep the full workload while measuring the actual bounded local hardware.
	// Existing current-state rows contribute the remaining one million events.
	seed := func(f *observabilityFixture) {
		ctx := context.Background()
		for first := 100; first < 1000; first += 100 {
			if _, err := f.admin.Exec(ctx, `INSERT INTO discovery_events(organization_id,device_id,scope,entity_id,kind,application_id)
				SELECT $1,d.id,'endpoint','process/'||n,'identified','openclaw'
				FROM devices d CROSS JOIN generate_series($2::integer,$3::integer)n
				WHERE d.organization_id=$1 AND d.id::text LIKE '00000000-0000-4000-8000-%'`, f.org, first, first+99); err != nil {
				t.Fatal(err)
			}
			t.Logf("Prepared %d/9 million historical events", first/100)
		}
	}
	runDiscoveryLoadProfile(t, 10000, 100, false, seed, peakSeconds)
}

func TestDiscoveryLoadDNSHintsSmoke(t *testing.T) {
	runDiscoveryLoadSmoke(t, 1000, 100, true)
}

func runDiscoveryLoadSmoke(t *testing.T, fleet, objectsPerDevice int, dnsHints bool) {
	runDiscoveryLoadSmokeWithSeed(t, fleet, objectsPerDevice, dnsHints, nil)
}

func runDiscoveryLoadSmokeWithSeed(t *testing.T, fleet, objectsPerDevice int, dnsHints bool, seed func(*observabilityFixture)) {
	runDiscoveryLoadProfile(t, fleet, objectsPerDevice, dnsHints, seed, 20)
}

func runDiscoveryLoadProfile(t *testing.T, fleet, objectsPerDevice int, dnsHints bool, seed func(*observabilityFixture), peakSeconds int) {
	if os.Getenv("MILVAGO_DISCOVERY_LOAD_SMOKE") != "1" {
		t.Skip("separate required load smoke: MILVAGO_DISCOVERY_LOAD_SMOKE=1 with an isolated test database")
	}
	// Sampling is global: this profile runs alone, never in parallel. Keep
	// bootstrap and cleanup outside the measured blocking epoch.
	runtime.SetBlockProfileRate(0)
	defer runtime.SetBlockProfileRate(0)
	dbTiming := &discoveryLoadTrace{}
	instrumentDiscoveryLoadWASM(t, dbTiming)
	f := newObservabilityFixtureWithTracer(t, dbTiming)
	failureSnapshot := newDiscoveryLoadFailureSnapshot(t)
	t.Cleanup(func() { dbTiming.logEpoch(t) })
	startDiscoveryLoadPools(t, f)
	devices := seedDiscoveryLoadFleet(t, f, fleet, dnsHints)
	callRaw := discoveryLoadHandler(f)
	call := func(d discoveryLoadDevice, path string, body any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		method := "POST"
		if body == nil {
			method = "GET"
		}
		return callRaw(d, path, method, raw)
	}
	if seed != nil {
		seed(f)
	}
	prepareDiscoveryLoadPolicies(t, devices, call)
	seedDiscoveryLoadInventory(t, f, objectsPerDevice)
	historicalRows, readPaths := discoveryLoadReadPlan(t, f, fleet, objectsPerDevice)
	warmDiscoveryLoadReads(t, f, readPaths)
	before := sampleDiscoveryLoadResources()
	entities, matches, queries := discoveryLoadFacts(dnsHints)
	reportTemplate, templateError := newDiscoveryLoadReportTemplate(entities, matches, queries)
	if templateError != nil {
		t.Fatal("invalid synthetic report template")
	}
	run := newDiscoveryLoadRun()
	run.failureSnapshot = failureSnapshot
	var workers sync.WaitGroup
	// Independent agents are concurrent clients. Four serial clients would cap
	// the generator at 4 / handler latency before the server's own admission.
	// Keep both the client concurrency and queue bounded; WASM remains capped at 4.
	// At 99 arrivals/s a 200 ms handler needs at least 20 concurrent clients.
	// Bound the generator at 32 so it does not impose its own lower throughput.
	for n := 0; n < 32; n++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for job := range run.work {
				run.submit(t, job, devices[job.index], callRaw, reportTemplate)
			}
		}()
	}
	stop := make(chan struct{})
	var readers sync.WaitGroup
	people := discoveryLoadReaders(t, f, 100)
	walEpoch := failureSnapshot.beginWAL(t, f.a.db)
	for n := 0; n < 10; n++ {
		readers.Add(1)
		go func(first int) {
			defer readers.Done()
			run.readLoop(t, first, people, readPaths, stop)
		}(n)
	}
	cpuBefore := discoveryLoadCPUStats()
	dbTiming.begin()
	runtime.SetBlockProfileRate(1_000_000)
	measurementStarted := time.Now()
	minimumOffered := run.offerPhases(t, fleet, peakSeconds)
	close(run.work)
	workers.Wait()
	close(stop)
	readers.Wait()
	dbTiming.end()
	runtime.SetBlockProfileRate(0)
	cpuAfter := discoveryLoadCPUStats()
	quota, _ := os.ReadFile("/sys/fs/cgroup/cpu.max")
	t.Logf("cgroup CPU: quota=%q wall=%s usage=%s throttled=%s throttled periods=%d/%d", strings.TrimSpace(string(quota)), time.Since(measurementStarted), time.Duration(cpuAfter["usage_usec"]-cpuBefore["usage_usec"])*time.Microsecond, time.Duration(cpuAfter["throttled_usec"]-cpuBefore["throttled_usec"])*time.Microsecond, cpuAfter["nr_throttled"]-cpuBefore["nr_throttled"], cpuAfter["nr_periods"]-cpuBefore["nr_periods"])
	// All diagnostic producers have stopped; join its one owned worker before
	// fixture cleanup. Its capture never holds the workload statistics mutex.
	failureSnapshot.wait()
	failureSnapshot.endWAL(t, walEpoch, run.ingest, run.reads, run.ingestCodes)
	run.logCompleted(t)
	t.Logf("BOUNDED LOCAL PROFILE: %d devices, %d seeded current objects, %d seeded historical rows, 100 facts per report; peak=%ds; %d ingest responses, %d interactive reads, %d failures", fleet, fleet*objectsPerDevice, historicalRows, peakSeconds, run.ingest, run.reads, run.failed)
	t.Logf("admission rejected=%d, HTTP errors=%v, ingest >=1s=%d, reads >=500ms=%d >=1s=%d", run.rejectedAdmission, run.responseCodes, run.ingestSlow, run.readSlow500, run.readSlow1000)
	t.Logf("HTTP errors by operation: ingest=%v reads=%v", run.ingestCodes, run.readCodes)
	t.Logf("interactive failures by route=%v", run.readPathFailures)
	if !run.abort.waitUntil(time.Now()) {
		t.Error("load profile aborted after first HTTP failure or rejected admission; capacity is not qualified")
		return
	}
	verifyDiscoveryLoadReaderAdmission(t, f, people)
	run.requireTargets(t, readPaths, minimumOffered)
	requireDiscoveryLoadDurable(t, f, run.acknowledged)
	if dnsHints {
		requireDiscoveryLoadDNSDedup(t, f, fleet, run.sent)
	}
	requireBoundedDiscoveryLoadResources(t, before)
}

type discoveryLoadDevice struct {
	ID         string `json:"id"`
	Credential string `json:"credential"`
	Revision   int64  `json:"-"`
	Peer       string `json:"-"`
}

type discoveryLoadCall func(d discoveryLoadDevice, path, method string, raw []byte) *httptest.ResponseRecorder

type discoveryLoadJob struct {
	index     int
	sequence  int64
	offered   time.Time
	attempted time.Time
}

// Counters shared by the generator, the agent workers and the readers. The
// mutex guards everything below it until all of them have drained.
type discoveryLoadRun struct {
	work                                                         chan discoveryLoadJob
	abort                                                        *discoveryLoadAbort
	sent                                                         int // owned by the generator
	failureSnapshot                                              *discoveryLoadFailureSnapshot
	activeIngest, activeReads                                    atomic.Int64
	mutex                                                        sync.Mutex
	acknowledged                                                 map[string]int64
	ingest, ingestSlow, failed, reads, readSlow500, readSlow1000 int
	rejectedAdmission                                            int
	responseCodes, ingestCodes, readCodes                        map[int]int
	serviceTimes, queueTimes                                     []time.Duration
	readPathCounts, readPathSlow500, readPathSlow1000            map[string]int
	readPathFailures                                             map[string]map[int]int
}

func newDiscoveryLoadRun() *discoveryLoadRun {
	// Absorb a brief client scheduler pause at the 99/s spike without losing
	// arrivals. This queue is bounded at under one second of peak traffic;
	// latency still includes the original arrival time and must meet the SLO.
	return &discoveryLoadRun{
		work: make(chan discoveryLoadJob, 64), abort: newDiscoveryLoadAbort(), acknowledged: map[string]int64{},
		responseCodes: map[int]int{}, ingestCodes: map[int]int{}, readCodes: map[int]int{},
		readPathCounts: map[string]int{}, readPathSlow500: map[string]int{}, readPathSlow1000: map[string]int{},
		readPathFailures: map[string]map[int]int{},
	}
}

func startDiscoveryLoadPools(t testing.TB, f *observabilityFixture) {
	t.Helper()
	startup, cancelStartup := context.WithTimeout(context.Background(), 10*time.Second)
	if err := f.a.OpenServingPools(startup); err != nil {
		cancelStartup()
		t.Fatal("load fixture could not start production serving pools", err)
	}
	cancelStartup()
	t.Cleanup(f.a.CloseServingPools)
	_, _, businessSlots := f.a.ingestAdmission.snapshot(false)
	_, _, technicalSlots := f.a.ingestAdmission.snapshot(true)
	if f.a.db.Config().MaxConns > controlConnections || f.a.readDB.Config().MaxConns != readConnections || f.a.ingestDB.Config().MaxConns != ingestConnections || businessSlots+technicalSlots != int(ingestConnections) {
		t.Fatal("load fixture does not use the production connection budget")
	}
	t.Logf("RESOURCE PROFILE: CPUs=%d GOMAXPROCS=%d control_pool=%d read_pool=%d ingest_pool=%d business_slots=%d technical_slots=%d WASM_slots=4", runtime.NumCPU(), runtime.GOMAXPROCS(0), f.a.db.Config().MaxConns, f.a.readDB.Config().MaxConns, f.a.ingestDB.Config().MaxConns, businessSlots, technicalSlots)
}

func seedDiscoveryLoadFleet(t testing.TB, f *observabilityFixture, fleet int, dnsHints bool) []discoveryLoadDevice {
	t.Helper()
	ctx := context.Background()
	devices := make([]discoveryLoadDevice, fleet)
	for n := range devices {
		devices[n] = discoveryLoadDevice{ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", n+1), Credential: randomToken(), Peer: fmt.Sprintf("10.%d.%d.%d:40000", (n+1)>>16, ((n+1)>>8)&255, (n+1)&255)}
	}
	records := []map[string]string{}
	for _, d := range devices {
		records = append(records, map[string]string{"id": d.ID, "credential_hash": hex.EncodeToString(hash(d.Credential))})
	}
	raw, _ := json.Marshal(records)
	if _, err := f.admin.Exec(ctx, `INSERT INTO devices(organization_id,id,credential_hash,hostname,platform,version,status,kind,capabilities) SELECT $1,id::uuid,decode(credential_hash,'hex'),'Synthetic load host','test','0.7.0','approved','browser','["discovery-v1"]' FROM jsonb_to_recordset($2) x(id text,credential_hash text)`, f.org, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO discovery_settings(organization_id,revision,configuration) VALUES($1,1,'{"host":true,"containers":false,"virtual_machines":false,"guest_read":false,"guest_execute":false,"http":false,"network":false,"interval_seconds":300}')`, f.org); err != nil {
		t.Fatal(err)
	}
	if dnsHints {
		if _, err := f.admin.Exec(ctx, `UPDATE discovery_settings SET configuration=jsonb_set(configuration,'{network}','true') WHERE organization_id=$1`, f.org); err != nil {
			t.Fatal(err)
		}
	}
	return devices
}

func discoveryLoadHandler(f *observabilityFixture) discoveryLoadCall {
	return func(d discoveryLoadDevice, path, method string, raw []byte) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, bytes.NewReader(raw))
		// Model distinct socket peers. Sharing httptest's default address would
		// measure the 6,000/minute single-peer abuse guard during preparation.
		// The actual handler and its peer/global/device limits remain enabled.
		request.RemoteAddr = d.Peer
		request.Header.Set("Authorization", "Bearer "+d.Credential)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		f.a.Handler().ServeHTTP(response, request)
		return response
	}
}

func prepareDiscoveryLoadPolicies(t *testing.T, devices []discoveryLoadDevice, call func(discoveryLoadDevice, string, any) *httptest.ResponseRecorder) {
	t.Helper()
	fleet := len(devices)
	// Preparation is sequential and bounded by the fleet. Artificial pacing here
	// would add ten minutes to the five profiles before the measured arrivals.
	for n := range devices {
		response := call(devices[n], "/v1/discovery/policy", nil)
		requireHTTP(t, response, 200)
		var signed struct {
			Payload string `json:"payload"`
		}
		if json.Unmarshal(response.Body.Bytes(), &signed) != nil {
			t.Fatal("invalid policy")
		}
		payload, _ := base64.StdEncoding.DecodeString(signed.Payload)
		var policy struct {
			Revision int64 `json:"revision"`
		}
		if json.Unmarshal(payload, &policy) != nil || policy.Revision == 0 {
			t.Fatal("missing policy revision")
		}
		devices[n].Revision = policy.Revision
		if (n+1)%1000 == 0 {
			t.Logf("Prepared %d/%d synthetic device identities; no agents installed", n+1, fleet)
		}
	}
}

func seedDiscoveryLoadInventory(t testing.TB, f *observabilityFixture, objectsPerDevice int) {
	t.Helper()
	ctx := context.Background()
	for _, query := range []string{
		`INSERT INTO discovery_entities(organization_id,device_id,scope,id,kind,sequence) SELECT $1,d.id,'endpoint','process/'||n,'process',1 FROM devices d CROSS JOIN generate_series(0,$2::integer)n WHERE d.organization_id=$1 AND d.id::text LIKE '00000000-0000-4000-8000-%'`,
		`INSERT INTO discovery_identifications(organization_id,device_id,scope,entity_id,application_id,signature_id,signature_revision,state,evidence,sequence) SELECT $1,d.id,'endpoint','process/'||n,'openclaw','openclaw.process',1,'executed','[]',1 FROM devices d CROSS JOIN generate_series(0,$2::integer)n WHERE d.organization_id=$1 AND d.id::text LIKE '00000000-0000-4000-8000-%'`,
		`INSERT INTO discovery_events(organization_id,device_id,scope,entity_id,kind,application_id) SELECT $1,d.id,'endpoint','process/'||n,'identified','openclaw' FROM devices d CROSS JOIN generate_series(0,$2::integer)n WHERE d.organization_id=$1 AND d.id::text LIKE '00000000-0000-4000-8000-%'`,
	} {
		if _, err := f.admin.Exec(ctx, query, f.org, objectsPerDevice-1); err != nil {
			t.Fatal(err)
		}
	}
	// Bulk fixture inserts need planner statistics before the first aggregate.
	for _, table := range []string{"devices", "discovery_entities", "discovery_identifications", "discovery_events"} {
		if _, err := f.admin.Exec(ctx, "ANALYZE "+table); err != nil {
			t.Fatal(err)
		}
	}
}

// Returns the seeded history volume and the interactive routes to measure.
func discoveryLoadReadPlan(t testing.TB, f *observabilityFixture, fleet, objectsPerDevice int) (int64, []string) {
	t.Helper()
	ctx := context.Background()
	historicalRows := int64(fleet * objectsPerDevice)
	readPaths := []string{"/api/discovery/applications?limit=50"}
	if os.Getenv("MILVAGO_DISCOVERY_HISTORY_10M") == "1" {
		for table, expected := range map[string]int64{
			"devices": int64(fleet), "discovery_entities": int64(fleet * objectsPerDevice),
			"discovery_identifications": int64(fleet * objectsPerDevice), "discovery_events": int64(fleet * 1000),
		} {
			var count int64
			if err := f.admin.QueryRow(ctx, "SELECT count(*) FROM "+table+" WHERE organization_id=$1", f.org).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != expected {
				t.Fatalf("historical workload %s: got %d, want %d", table, count, expected)
			}
			if table == "discovery_events" {
				historicalRows = count
			}
			t.Logf("Verified workload %s: %d rows", table, count)
		}
		readPaths = append(readPaths, "/api/discovery/applications/openclaw/instances?limit=50",
			"/api/discovery/applications/openclaw/locations?limit=50", "/api/discovery/events?limit=50",
			"/api/discovery/coverage?limit=50", "/api/discovery/environments?limit=50")
	}
	return historicalRows, readPaths
}

func warmDiscoveryLoadReads(t testing.TB, f *observabilityFixture, readPaths []string) {
	t.Helper()
	// Warm lazy DB/WASM/cache resources before comparing bounded resource use.
	for _, path := range readPaths {
		started := time.Now()
		response := f.call("GET", path, nil, "")
		elapsed := time.Since(started)
		// Record only the fixed fixture route, never the query or response body.
		route, _, _ := strings.Cut(path, "?")
		t.Logf("discovery warmup route=%s status=%d elapsed=%s", route, response.Code, elapsed)
		if response.Code != 200 {
			t.Fatalf("warmup failed for %s: HTTP %d, want 200", route, response.Code)
		}
	}
}

func discoveryLoadFacts(dnsHints bool) ([]any, []any, []any) {
	entities := []any{}
	matches := []any{}
	observed := time.Now().Unix()
	for n := 0; n < 100; n++ {
		id := "process/" + strconv.Itoa(n)
		entities = append(entities, map[string]any{"id": id, "kind": "process"})
		matches = append(matches, map[string]any{"entity_id": id, "application_id": "openclaw", "signature_id": "openclaw.process", "signature_revision": 1, "state": "executed", "evidence": []any{map[string]any{"fact_id": "fact/" + strconv.Itoa(n), "source": "host_process", "observed_at": observed, "fields": []string{"executable"}}}})
	}
	queries := []any{}
	if dnsHints {
		entities = append(entities, map[string]any{"id": "host/dns", "kind": "host"})
		for _, provider := range []string{"openai", "anthropic", "google", "mistral"} {
			queries = append(queries, map[string]any{"entity_id": "host/dns", "provider": provider, "evidence": map[string]any{"fact_id": "fact/dns-" + provider, "source": "host_dns_query", "observed_at": observed, "fields": []string{"remote_host"}}})
		}
	}
	return entities, matches, queries
}

// One synthetic agent submission, measured from the arrival it was offered at.
func (run *discoveryLoadRun) submit(t *testing.T, job discoveryLoadJob, d discoveryLoadDevice, callRaw discoveryLoadCall, reportTemplate discoveryLoadReportTemplate) {
	t.Helper()
	received := time.Now()
	reportObserved := time.Now().Unix()
	start := time.Now()
	run.activeIngest.Add(1)
	response := callRaw(d, "/v1/discovery/reports", "POST", reportTemplate.encode(d.Revision, job.sequence, reportObserved))
	elapsed := time.Since(start)
	run.activeIngest.Add(-1)
	firstFailure, slowResponse := false, false
	run.mutex.Lock()
	run.serviceTimes = append(run.serviceTimes, elapsed)
	run.queueTimes = append(run.queueTimes, start.Sub(job.offered))
	run.ingest++
	if time.Since(job.offered) >= time.Second {
		run.ingestSlow++
		slowResponse = true
	}
	if response.Code != 200 {
		run.failed++
		run.responseCodes[response.Code]++
		run.ingestCodes[response.Code]++
		if run.abort.fail() {
			firstFailure = true
			t.Logf("first workload failure: ingest HTTP %d handler=%s offered_to_start=%s generator_attempt_lateness=%s worker_wait_after_attempt=%s report_build=%s queued_at_log=%d active_ingest_at_log=%d active_reads_at_log=%d; stop scheduling", response.Code, elapsed, start.Sub(job.offered), job.attempted.Sub(job.offered), received.Sub(job.attempted), start.Sub(received), len(run.work), run.activeIngest.Load(), run.activeReads.Load())
		}
	} else if job.sequence > run.acknowledged[d.ID] {
		run.acknowledged[d.ID] = job.sequence
	}
	run.mutex.Unlock()
	run.captureFailure(t, firstFailure, response.Code == 200 && slowResponse)
}

func (run *discoveryLoadRun) captureFailure(t *testing.T, firstFailure, slow bool) {
	t.Helper()
	if firstFailure {
		run.failureSnapshot.trigger(t, "http_failure")
	} else if slow {
		run.failureSnapshot.trigger(t, "slow_response")
	}
}

func (run *discoveryLoadRun) read(t *testing.T, person *observabilityFixture, path string, offered time.Time) {
	t.Helper()
	start := time.Now()
	run.activeReads.Add(1)
	response := person.call("GET", path, nil, "")
	elapsed := time.Since(start)
	run.activeReads.Add(-1)
	firstFailure := false
	run.mutex.Lock()
	run.reads++
	run.readPathCounts[path]++
	if elapsed >= 500*time.Millisecond {
		run.readPathSlow500[path]++
	}
	if elapsed >= time.Second {
		run.readPathSlow1000[path]++
	}
	if elapsed >= 500*time.Millisecond {
		run.readSlow500++
	}
	if elapsed >= time.Second {
		run.readSlow1000++
	}
	if response.Code != 200 {
		run.failed++
		run.responseCodes[response.Code]++
		run.readCodes[response.Code]++
		if run.readPathFailures[path] == nil {
			run.readPathFailures[path] = map[int]int{}
		}
		run.readPathFailures[path][response.Code]++
		if run.abort.fail() {
			firstFailure = true
			t.Logf("first workload failure: interactive HTTP %d route=%s elapsed=%s reader_tick_lateness=%s queued_at_log=%d active_ingest_at_log=%d active_reads_at_log=%d; stop scheduling", response.Code, path, elapsed, start.Sub(offered), len(run.work), run.activeIngest.Load(), run.activeReads.Load())
		}
	}
	run.mutex.Unlock()
	run.captureFailure(t, firstFailure, response.Code == 200 && elapsed >= time.Second)
}

// Each real synthetic person reads once every ten seconds; quotas stay active.
func (run *discoveryLoadRun) readLoop(t *testing.T, first int, people []*observabilityFixture, readPaths []string, stop <-chan struct{}) {
	t.Helper()
	turn := first
	personIndex := first
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-run.abort.done:
			return
		case offered := <-ticker.C:
			path := readPaths[turn%len(readPaths)]
			turn++
			person := people[personIndex]
			personIndex = (personIndex + 10) % len(people)
			run.read(t, person, path, offered)
		}
	}
}

// Queues one arrival without blocking; a full queue is a rejected admission.
func (run *discoveryLoadRun) offer(t *testing.T, fleet int, sequence int64, offered time.Time) {
	t.Helper()
	// Timestamp the enqueue attempt, not a claimed exact channel-send instant.
	// The original offered time remains the end-to-end latency/SLO origin.
	attempted := time.Now()
	select {
	case run.work <- discoveryLoadJob{index: run.sent % fleet, sequence: sequence + int64(run.sent), offered: offered, attempted: attempted}:
		run.sent++
	default:
		firstFailure := false
		run.mutex.Lock()
		run.failed++
		run.rejectedAdmission++
		if run.abort.fail() {
			firstFailure = true
			t.Logf("first workload failure: admission rejected generator_attempt_lateness=%s queued_at_log=%d active_ingest_at_log=%d active_reads_at_log=%d; stop scheduling", attempted.Sub(offered), len(run.work), run.activeIngest.Load(), run.activeReads.Load())
		}
		run.mutex.Unlock()
		if firstFailure {
			run.failureSnapshot.trigger(t, "admission")
		}
	}
}

// Returns the number of arrivals the started phases were meant to offer.
func (run *discoveryLoadRun) offerPhases(t *testing.T, fleet, peakSeconds int) int {
	t.Helper()
	sequence := time.Now().UnixMilli()
	rates := []int{33, 33, 33}
	if fleet == 10000 {
		rates[1] = 99 // Short x3 spike, followed by recovery at the nominal rate.
	}
	minimumOffered := 0
	for phase, rate := range rates {
		seconds := 20
		if phase == 1 {
			seconds = peakSeconds
		}
		phaseStarted := time.Now()
		run.mutex.Lock()
		serviceFrom, queueFrom, rejectedFrom := len(run.serviceTimes), len(run.queueTimes), run.rejectedAdmission
		run.mutex.Unlock()
		minimumOffered += rate * seconds
		// Absolute arrival times retain every offered request when the scheduler
		// is briefly delayed. Ticker drops would otherwise hide generator loss.
		for arrival := 0; arrival < rate*seconds; arrival++ {
			offered := phaseStarted.Add(time.Duration(arrival+1) * time.Second / time.Duration(rate))
			if !run.abort.waitUntil(offered) {
				return minimumOffered
			}
			if arrival > 0 && arrival%(rate*60) == 0 {
				logDiscoveryLoadSample(t, phase, arrival/rate)
			}
			run.offer(t, fleet, sequence, offered)
		}
		run.logPhase(t, phase, rate, phaseStarted, serviceFrom, queueFrom, rejectedFrom)
	}
	return minimumOffered
}

func logDiscoveryLoadSample(t testing.TB, phase, second int) {
	t.Helper()
	var sample runtime.MemStats
	runtime.ReadMemStats(&sample)
	fds, _ := os.ReadDir("/proc/self/fd")
	t.Logf("resource sample phase=%d second=%d: heap=%d bytes goroutines=%d fd=%d", phase+1, second, sample.HeapAlloc, runtime.NumGoroutine(), len(fds))
}

func (run *discoveryLoadRun) logPhase(t testing.TB, phase, rate int, phaseStarted time.Time, serviceFrom, queueFrom, rejectedFrom int) {
	t.Helper()
	run.mutex.Lock()
	services := append([]time.Duration(nil), run.serviceTimes[serviceFrom:]...)
	queues := append([]time.Duration(nil), run.queueTimes[queueFrom:]...)
	rejections := run.rejectedAdmission - rejectedFrom
	run.mutex.Unlock()
	sort.Slice(services, func(i, j int) bool { return services[i] < services[j] })
	sort.Slice(queues, func(i, j int) bool { return queues[i] < queues[j] })
	if len(services) > 0 {
		t.Logf("phase %d: offered %d/s for %s; completed %d; handler p95=%s max=%s; generator queue p95=%s max=%s; pending=%d; rejected=%d", phase+1, rate, time.Since(phaseStarted), len(services), services[(len(services)-1)*95/100], services[len(services)-1], queues[(len(queues)-1)*95/100], queues[len(queues)-1], len(run.work), rejections)
	}
}

// A break out of phases skips its per-phase log. Always report completed
// requests after draining, including an aborted peak, without changing SLOs.
func (run *discoveryLoadRun) logCompleted(t testing.TB) {
	t.Helper()
	sort.Slice(run.serviceTimes, func(i, j int) bool { return run.serviceTimes[i] < run.serviceTimes[j] })
	sort.Slice(run.queueTimes, func(i, j int) bool { return run.queueTimes[i] < run.queueTimes[j] })
	if len(run.serviceTimes) > 0 {
		t.Logf("all completed workload: count=%d handler p95=%s max=%s; offered-to-handler-start p95=%s max=%s; queued=%d active_ingest=%d active_reads=%d", len(run.serviceTimes), run.serviceTimes[(len(run.serviceTimes)-1)*95/100], run.serviceTimes[len(run.serviceTimes)-1], run.queueTimes[(len(run.queueTimes)-1)*95/100], run.queueTimes[len(run.queueTimes)-1], len(run.work), run.activeIngest.Load(), run.activeReads.Load())
	}
}

func (run *discoveryLoadRun) requireTargets(t testing.TB, readPaths []string, minimumOffered int) {
	t.Helper()
	t.Logf("interactive route counts=%v slow500ms=%v slow1s=%v", run.readPathCounts, run.readPathSlow500, run.readPathSlow1000)
	for _, path := range readPaths {
		count := run.readPathCounts[path]
		if count == 0 || run.readPathSlow500[path]*100 > count*5 || run.readPathSlow1000[path]*100 > count {
			t.Errorf("interactive route latency target failed: %s count=%d slow500ms=%d slow1s=%d", path, count, run.readPathSlow500[path], run.readPathSlow1000[path])
		}
	}

	if run.failed != 0 {
		t.Errorf("load smoke lost admission or returned errors: %d", run.failed)
	}
	if run.ingest < minimumOffered-80 {
		t.Errorf("offered nominal rate was not maintained: %d requests", run.ingest)
	}
	if run.ingestSlow*100 > run.ingest*5 {
		t.Errorf("ingest p95 exceeded one second: %d/%d", run.ingestSlow, run.ingest)
	}
	if run.reads == 0 || run.readSlow500*100 > run.reads*5 || run.readSlow1000*100 > run.reads {
		t.Errorf("interactive latency targets failed: >=500ms %d, >=1s %d, total %d", run.readSlow500, run.readSlow1000, run.reads)
	}
}

func requireDiscoveryLoadDurable(t testing.TB, f *observabilityFixture, acknowledged map[string]int64) {
	t.Helper()
	ctx := context.Background()
	rows, err := f.admin.Query(ctx, `SELECT device_id::text,sequence,finalized FROM discovery_scans WHERE organization_id=$1`, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var stored int64
		var finalized bool
		if err = rows.Scan(&id, &stored, &finalized); err != nil {
			t.Fatal(err)
		}
		if minimum, ok := acknowledged[id]; ok {
			if stored < minimum || !finalized {
				t.Fatal("acknowledged page was not durable")
			}
			delete(acknowledged, id)
		}
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(acknowledged) != 0 {
		t.Fatal("acknowledged device scans are missing", len(acknowledged))
	}
	rows.Close()
}

func requireDiscoveryLoadDNSDedup(t testing.TB, f *observabilityFixture, fleet, sent int) {
	t.Helper()
	ctx := context.Background()
	var queries, contacts int
	if err := f.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM discovery_events WHERE organization_id=$1 AND kind='provider_domain_queried'),(SELECT count(*) FROM discovery_communications WHERE organization_id=$1)`, f.org).Scan(&queries, &contacts); err != nil || queries != 4*min(fleet, sent) || contacts != 0 {
		t.Fatal("DNS load deduplication/contact separation", queries, contacts, err)
	}
	t.Logf("DNS load: %d daily provider hints retained; repeated requests created no contacts", queries)
}

type discoveryLoadResources struct {
	heap            uint64
	goroutines, fds int
}

func sampleDiscoveryLoadResources() discoveryLoadResources {
	runtime.GC()
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	goroutines := runtime.NumGoroutine()
	fds, _ := os.ReadDir("/proc/self/fd")
	return discoveryLoadResources{heap: memory.HeapAlloc, goroutines: goroutines, fds: len(fds)}
}

// This is a short regression bound, not a proof of long-term leak freedom.
func requireBoundedDiscoveryLoadResources(t testing.TB, before discoveryLoadResources) {
	t.Helper()
	after := sampleDiscoveryLoadResources()
	t.Logf("short resource sample: live heap %d -> %d bytes; goroutines %d -> %d; FD %d -> %d", before.heap, after.heap, before.goroutines, after.goroutines, before.fds, after.fds)
	if after.heap > before.heap+128*1024*1024 || after.goroutines > before.goroutines+32 || after.fds > before.fds+32 {
		t.Fatal("short load exceeded bounded retained resources")
	}
}

func discoveryLoadCPUStats() map[string]int64 {
	out := map[string]int64{}
	raw, err := os.ReadFile("/sys/fs/cgroup/cpu.stat")
	if err != nil || len(raw) > 4096 {
		return out
	}
	fields := strings.Fields(string(raw))
	for n := 0; n+1 < len(fields); n += 2 {
		value, err := strconv.ParseInt(fields[n+1], 10, 64)
		if err == nil {
			out[fields[n]] = value
		}
	}
	return out
}
