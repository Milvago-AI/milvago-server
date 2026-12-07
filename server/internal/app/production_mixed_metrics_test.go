package app

import (
	"context"
	"fmt"
	"math"
	"testing"
	"time"
)

// Two equal phases cover twelve hours. This is a generator bound, not evidence
// that a loaded database or the running product has completed qualification.
const productionMixedMaxPhaseTicks = 12 * 60 * 60 * 100 / 2
const productionMixedLatencyBuckets = 5001

type productionMixedResult struct {
	phase, status, retries int
	business               bool
	health                 bool
	healthOnly             bool
	control                int
	lag                    time.Duration
	code                   string
}

type productionMixedSummary struct {
	Count, Retries, Failures int
	ScheduledOverFiveSeconds int
	P95MS, P99MS, MaxMS      float64
}

type productionMixedReport struct {
	Classes        map[string]productionMixedSummary `json:"classes"`
	Health         map[string]productionMixedSummary `json:"health_classes,omitempty"`
	Controls       map[string]productionMixedSummary `json:"control_classes,omitempty"`
	SeparateHealth bool                              `json:"separate_health_requests,omitempty"`
	Errors         map[string]int                    `json:"errors"`
	Invalid        int                               `json:"invalid_results"`
}

type productionMixedMetric struct {
	summary  productionMixedSummary
	buckets  [productionMixedLatencyBuckets]uint64
	overflow uint64
}

type productionMixedMetrics struct {
	classes        [4]productionMixedMetric
	health         [2]productionMixedMetric
	controls       [4]productionMixedMetric
	separateHealth bool
	errors         map[string]int
	invalid        int
}

func productionMixedClass(i int) string {
	kind := "heartbeat"
	if i%2 == 1 {
		kind = "business"
	}
	return fmt.Sprintf("phase%d_%s", i/2, kind)
}

// Never retain or print arbitrary response text as a metric label. The bounded
// input body may contain a distinct error on every request, including secrets.
func productionMixedError(code string) string {
	switch code {
	case "", "client_request", "client_transport", "client_cancelled", "invalid_response", "ingest_busy", "missing_retry_delay", "invalid_acknowledgement", "invalid_health_acknowledgement":
		return code
	default:
		return "server_error"
	}
}

func (m *productionMixedMetrics) add(item productionMixedResult) {
	if item.phase < 0 || item.phase > 1 || item.retries < 0 || item.retries > 2 || item.lag < 0 || (item.business && item.health) ||
		(item.healthOnly && !item.health) || item.control < productionAgentNoControl || item.control > productionAgentCatalogue ||
		(item.control != productionAgentNoControl && (item.business || item.health || item.healthOnly)) {
		m.invalid++
		return
	}
	index := 2 * item.phase
	if item.business {
		index++
	}
	c := &m.classes[index]
	if item.healthOnly {
		c = &m.health[item.phase]
		m.separateHealth = true
	} else if item.control != productionAgentNoControl {
		c = &m.controls[2*item.phase+item.control-1]
	}
	failed := c.observe(item)
	if item.health && !item.healthOnly {
		m.health[item.phase].observe(item)
	}
	if failed {
		status := "other"
		switch item.status {
		case 0, 200, 400, 401, 403, 409, 413, 429, 500, 502, 503, 504:
			status = fmt.Sprint(item.status)
		}
		if m.errors == nil {
			m.errors = make(map[string]int)
		}
		m.errors[status+"/"+productionMixedError(item.code)]++
	}
}

func (c *productionMixedMetric) observe(item productionMixedResult) bool {
	c.summary.Count++
	c.summary.Retries += item.retries
	c.summary.MaxMS = max(c.summary.MaxMS, float64(item.lag)/float64(time.Millisecond))
	// Compare before rounding: adding a millisecond to an arbitrary duration
	// can overflow. Overflows retain their maximum and always fail freshness.
	if item.lag > 5*time.Second {
		c.overflow++
	} else {
		bucket := int(item.lag / time.Millisecond)
		if item.lag%time.Millisecond != 0 {
			bucket++
		}
		c.buckets[bucket]++
	}
	if item.lag >= 5*time.Second {
		c.summary.ScheduledOverFiveSeconds++
	}
	if item.status != 200 || item.code != "" {
		c.summary.Failures++
		return true
	}
	return false
}

func (m *productionMixedMetric) percentile(percent uint64) float64 {
	if m.summary.Count == 0 {
		return 0
	}
	// Nearest rank and rounding each bucket upward make the result conservative.
	rank := (uint64(m.summary.Count)*percent + 99) / 100
	var count uint64
	for i, n := range m.buckets {
		count += n
		if count >= rank {
			return float64(i)
		}
	}
	return m.summary.MaxMS
}

func (m *productionMixedMetrics) snapshot() productionMixedReport {
	out := productionMixedReport{Classes: make(map[string]productionMixedSummary, 4), Errors: make(map[string]int, len(m.errors)), Invalid: m.invalid, SeparateHealth: m.separateHealth}
	for i := range m.classes {
		c := &m.classes[i]
		s := c.summary
		s.P95MS, s.P99MS = c.percentile(95), c.percentile(99)
		out.Classes[productionMixedClass(i)] = s
	}
	for code, n := range m.errors {
		out.Errors[code] = n
	}
	for phase := range m.health {
		c := &m.health[phase]
		if c.summary.Count == 0 {
			continue
		}
		if out.Health == nil {
			out.Health = make(map[string]productionMixedSummary, 2)
		}
		s := c.summary
		s.P95MS, s.P99MS = c.percentile(95), c.percentile(99)
		out.Health[fmt.Sprintf("phase%d_health", phase)] = s
	}
	for index := range m.controls {
		c := &m.controls[index]
		if c.summary.Count == 0 {
			continue
		}
		if out.Controls == nil {
			out.Controls = make(map[string]productionMixedSummary, 4)
		}
		s := c.summary
		s.P95MS, s.P99MS = c.percentile(95), c.percentile(99)
		out.Controls[fmt.Sprintf("phase%d_%s", index/2, productionAgentControlName(index%2+1))] = s
	}
	return out
}

// Only this goroutine owns counters. Drain while producers are running, even
// after cancellation, so a full result queue cannot prevent worker shutdown.
func collectProductionMixedResults(input <-chan productionMixedResult, interval time.Duration, progress func(productionMixedReport)) productionMixedReport {
	var metrics productionMixedMetrics
	var ticks <-chan time.Time
	if interval > 0 && progress != nil {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		ticks = ticker.C
	}
	for {
		select {
		case item, ok := <-input:
			if !ok {
				return metrics.snapshot()
			}
			metrics.add(item)
		case <-ticks:
			progress(metrics.snapshot())
		}
	}
}

func productionMixedWait(ctx context.Context, until time.Time) bool {
	if ctx.Err() != nil {
		return false
	}
	wait := time.Until(until)
	if wait <= 0 {
		return true
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}

func TestProductionMixedMetricsQuantilesAreConservativeAndFailuresExact(t *testing.T) {
	var metrics productionMixedMetrics
	for i := range 100 {
		metrics.add(productionMixedResult{phase: 0, business: true, status: 200, lag: time.Duration(i)*time.Millisecond + time.Nanosecond})
	}
	before := metrics.snapshot()
	s := before.Classes["phase0_business"]
	if s.Count != 100 || s.P95MS != 95 || s.P99MS != 99 || s.Failures != 0 || len(before.Classes) != 4 {
		t.Fatal("lost requests, empty classes or conservative ranks", before)
	}
	for _, lag := range []time.Duration{5*time.Second - 1, 5 * time.Second, 5*time.Second + 1, time.Duration(math.MaxInt64)} {
		metrics.add(productionMixedResult{phase: 1, status: 200, lag: lag, retries: 2})
	}
	after := metrics.snapshot()
	s = after.Classes["phase1_heartbeat"]
	if s.Count != 4 || s.Retries != 8 || s.Failures != 0 || s.ScheduledOverFiveSeconds != 3 || s.P99MS != float64(time.Duration(math.MaxInt64))/float64(time.Millisecond) {
		t.Fatal("scheduled latency, protocol success or overflow misreported", s)
	}
	if before.Classes["phase1_heartbeat"].Count != 0 || len(before.Errors) != 0 {
		t.Fatal("progress snapshot mutated after publication")
	}
}

func TestProductionMixedMetricsBoundsCardinalityAndRejectsInvalidResults(t *testing.T) {
	var metrics productionMixedMetrics
	for i := range 20000 {
		metrics.add(productionMixedResult{phase: i % 2, business: i%3 == 0, status: i, code: fmt.Sprintf("SYNTHETIC_PRIVATE_%d", i)})
	}
	for _, item := range []productionMixedResult{{phase: -1}, {phase: 2}, {retries: -1}, {retries: 3}, {lag: -1}} {
		metrics.add(item)
	}
	report := metrics.snapshot()
	count, failures := 0, 0
	for _, s := range report.Classes {
		count += s.Count
		failures += s.Failures
	}
	if report.Invalid != 5 || count != 20000 || failures != 20000 || len(report.Errors) > 13 {
		t.Fatal("unbounded labels or invalid measurement accepted", report)
	}
	for code := range report.Errors {
		if len(code) > len("other/server_error") {
			t.Fatal("untrusted response content retained", code)
		}
	}
	var allocations = testing.AllocsPerRun(100, func() {
		metrics.add(productionMixedResult{status: 200, lag: time.Millisecond})
	})
	if allocations != 0 {
		t.Fatal("successful sample allocates per request", allocations)
	}
}

func TestProductionMixedMetricsDrainsWhileWorkersRun(t *testing.T) {
	input := make(chan productionMixedResult, 8)
	finished := make(chan productionMixedReport, 1)
	go func() { finished <- collectProductionMixedResults(input, 0, nil) }()
	const count = 100000
	go func() {
		defer close(input)
		for range count {
			input <- productionMixedResult{status: 200, lag: time.Millisecond}
		}
	}()
	select {
	case report := <-finished:
		if report.Classes["phase0_heartbeat"].Count != count {
			t.Fatal("drainer lost queued results", report)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("bounded queue deadlocked before producer shutdown")
	}
}

func TestProductionMixedWaitCancellationStopsPacingAndBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, until := range []time.Time{time.Now().Add(-time.Hour), time.Now().Add(12 * time.Hour)} {
		if productionMixedWait(ctx, until) {
			t.Fatal("cancelled fixture continued offering load")
		}
	}
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if productionMixedWait(ctx, time.Now().Add(time.Hour)) {
		t.Fatal("waiting ignored cancellation")
	}
	if !productionMixedWait(context.Background(), time.Now().Add(-time.Second)) {
		t.Fatal("ready tick was suppressed")
	}
}
