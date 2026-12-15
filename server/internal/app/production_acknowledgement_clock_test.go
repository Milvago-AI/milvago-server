package app

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Scheduling delay and successful backoff precede acknowledgement. They must
// remain visible as timings without being reported as an invalid protocol ACK.
func TestProductionAcknowledgementLatencyIsNotAProtocolFailure(t *testing.T) {
	var metrics productionMixedMetrics
	metrics.add(productionMixedResult{business: true, status: 200, lag: 5200 * time.Millisecond, retries: 2})
	report := metrics.snapshot()
	summary := report.Classes["phase0_business"]
	if summary.Count != 1 || summary.Failures != 0 || summary.ScheduledOverFiveSeconds != 1 || summary.Retries != 2 || summary.MaxMS != 5200 || len(report.Errors) != 0 {
		t.Fatal("valid delayed acknowledgement was reported as a protocol failure", report)
	}
	for _, item := range []productionMixedResult{
		{status: 200, code: "invalid_acknowledgement", lag: time.Millisecond},
		{status: 200, code: "invalid_health_acknowledgement", lag: time.Millisecond},
		{status: 503, code: "ingest_busy", lag: time.Millisecond},
		{code: "client_transport", lag: time.Millisecond},
	} {
		var failed productionMixedMetrics
		failed.add(item)
		got := failed.snapshot()
		if got.Classes["phase0_heartbeat"].Failures != 1 || len(got.Errors) != 1 {
			t.Fatal("failed or invalid acknowledgement was hidden", got)
		}
	}
}

func TestProductionAcknowledgedClockBoundsAndDeadlines(t *testing.T) {
	const device = "d4890000-0000-4000-8000-000000000001"
	const event = "d4890000-0000-4000-8000-000000000002"
	now := time.Now()
	newClock := func() *productionProjectionVisibility {
		v := &productionProjectionVisibility{}
		v.report.AcknowledgementClock = true
		v.admission(productionMixedReport{Classes: map[string]productionMixedSummary{
			"phase0_business": {Count: 1, MaxMS: 5200}, "phase1_business": {Count: 1, MaxMS: 6200},
		}})
		v.record(now.Add(-time.Second), now.Add(-900*time.Millisecond), 1, 0, 1, true, 1, false)
		return v
	}
	valid := productionMixedResult{status: 200}
	clock := newClock()
	clock.acknowledgeResult(valid, device, event, now.Add(-4500*time.Millisecond), true)
	batch := clock.takeAcknowledged(now)
	if len(batch) != 1 {
		t.Fatal("four-second ACK was not selected")
	}
	clock.finishAcknowledged(batch, now)
	if clock.snapshot().qualified() {
		t.Fatal("final acknowledgement custody was not required")
	}
	clock.finalizeAcknowledged(time.Now(), 1)
	if report := clock.snapshot(); !report.qualified() || report.AdmissionMS != 6200 || report.CheckedAcknowledgements != 1 || report.PendingAcknowledgements != 0 {
		t.Fatal("ACK clock used scheduled latency or lost its final custody proof", report)
	}
	for _, kind := range []string{"invalid-ack", "not-presence", "image-key", "future-ack", "clock-backwards", "late-probe", "missing-ack", "late-pending", "missing-checked", "new-after-final", "final-twice", "wrong-final-count", "pending-at-shutdown"} {
		t.Run(kind, func(t *testing.T) {
			v := newClock()
			at := now.Add(-4500 * time.Millisecond)
			item, present, key := valid, true, event
			switch kind {
			case "invalid-ack":
				item.code = "invalid_acknowledgement"
			case "not-presence":
				present = false
			case "image-key":
				key = "data:image/png;base64,AA=="
			case "future-ack":
				at = time.Now().Add(time.Minute)
			case "late-pending":
				at = time.Now().Add(-5 * time.Second)
			}
			if kind != "missing-ack" {
				v.acknowledgeResult(item, device, key, at, present)
			}
			switch kind {
			case "clock-backwards":
				_ = v.takeAcknowledged(now.Add(-10 * time.Second))
				v.finalizeAcknowledged(time.Now(), 1)
			case "late-probe":
				b := v.takeAcknowledged(now)
				v.finishAcknowledged(b, at.Add(5*time.Second))
				v.finalizeAcknowledged(time.Now(), 1)
			case "missing-checked":
				v.report.Acknowledged++
				v.finalizeAcknowledged(time.Now(), 2)
			case "new-after-final", "final-twice":
				v.finalizeAcknowledged(time.Now(), 1)
				if kind == "new-after-final" {
					v.acknowledgeResult(valid, device, event, time.Now(), true)
				} else {
					v.finalizeAcknowledged(time.Now(), 1)
				}
			case "wrong-final-count":
				v.finalizeAcknowledged(time.Now(), 2)
			case "pending-at-shutdown":
				b := v.takeAcknowledged(now)
				v.finalizeAcknowledged(time.Now(), 1)
				v.finishAcknowledged(b, at.Add(6*time.Second))
				if !v.snapshot().qualified() {
					t.Fatal("verified final visibility was replaced by cleanup time", v.snapshot())
				}
				return
			default:
				v.finalizeAcknowledged(time.Now(), 1)
			}
			if v.snapshot().qualified() {
				t.Fatal("invalid ACK visibility evidence was accepted", kind, v.snapshot())
			}
		})
	}
}

func TestProductionAcknowledgedClockConcurrentCapacity(t *testing.T) {
	v := &productionProjectionVisibility{}
	v.report.AcknowledgementClock = true
	var workers sync.WaitGroup
	for worker := 0; worker < 64; worker++ {
		workers.Go(func() {
			for n := 0; n < 64; n++ {
				v.acknowledgeResult(productionMixedResult{status: 200}, "d4890000-0000-4000-8000-000000000001", "d4890000-0000-4000-8000-000000000002", time.Now(), true)
			}
		})
	}
	workers.Wait()
	if r := v.snapshot(); r.Acknowledged != productionAcknowledgementLimit || r.PendingAcknowledgements != productionAcknowledgementLimit || r.AcknowledgementErrors != 0 {
		t.Fatal("concurrent ACK registration lost its bound", r)
	}
	v.acknowledgeResult(productionMixedResult{status: 200}, "d4890000-0000-4000-8000-000000000001", "d4890000-0000-4000-8000-000000000002", time.Now(), true)
	if r := v.snapshot(); r.Acknowledged != productionAcknowledgementLimit || r.PendingAcknowledgements != productionAcknowledgementLimit || r.AcknowledgementErrors != 1 || r.qualified() {
		t.Fatal("ACK registry overflow could qualify", r)
	}
}

// Per-ACK proofs use the actual receipt clock, independently of the old
// four-second event-window sampler's required one-second observation cadence.
// A newer published total may overtake an earlier HTTP response. Keep every
// unproven ACK and retry it against its original deadline instead of accepting it.
func TestProductionAcknowledgedClockRetriesAdvancingHTTPCountersBeforeDeadline(t *testing.T) {
	setup := func() (*productionProjectionVisibility, time.Time) {
		base := time.Now().Add(-time.Second)
		v := &productionProjectionVisibility{}
		v.report.AcknowledgementClock = true
		v.record(base.Add(-500*time.Millisecond), base.Add(-490*time.Millisecond), 1, 0, 1, true, 1, false)
		v.acknowledgeResult(productionMixedResult{status: 200}, "d4950000-0000-4000-8000-000000000001", "d4950000-0000-4000-8000-000000000002", base.Add(-100*time.Millisecond), true)
		batch := v.takeAcknowledged(base)
		// The coordinator retains a key when HTTP is behind the current total.
		v.finishAcknowledgedKeys(batch, []bool{false}, base.Add(5*time.Millisecond))
		v.record(base, base.Add(5*time.Millisecond), 1, 0, 2, true, 1, false)
		return v, base
	}
	clock, base := setup()
	if r := clock.snapshot(); r.failedAcknowledgedObservation() || r.PendingAcknowledgements != 1 || r.CheckedAcknowledgements != 0 {
		t.Fatal("a young unproven ACK was cancelled or silently accepted", r)
	}
	batch := clock.takeAcknowledged(base.Add(500 * time.Millisecond))
	clock.finishAcknowledgedKeys(batch, []bool{true}, base.Add(550*time.Millisecond))
	clock.record(base.Add(500*time.Millisecond), base.Add(550*time.Millisecond), 1, 0, 3, true, 3, false)
	clock.admission(productionMixedReport{Classes: map[string]productionMixedSummary{
		"phase0_business": {Count: 1, MaxMS: 10}, "phase1_business": {Count: 1, MaxMS: 10},
	}})
	clock.finalizeAcknowledged(time.Now(), 1)
	if r := clock.snapshot(); !r.qualified() || r.PendingAcknowledgements != 0 || r.CheckedAcknowledgements != 1 {
		t.Fatal("HTTP catch-up before the original deadline did not prove its ACK", r)
	}
	t.Run("HTTP-never-catches-up", func(t *testing.T) {
		v, base := setup()
		batch := v.takeAcknowledged(base.Add(time.Second))
		v.finishAcknowledgedKeys(batch, []bool{false}, base.Add(4900*time.Millisecond))
		if r := v.snapshot(); !r.failedAcknowledgedObservation() || r.qualified() || r.AcknowledgementErrors == 0 || r.Invisible == 0 {
			t.Fatal("missing HTTP proof crossed the five-second deadline", r)
		}
	})
	t.Run("published-total-below-proven-keys", func(t *testing.T) {
		v, base := setup()
		v.record(base.Add(time.Second), base.Add(1010*time.Millisecond), 2, 0, 1, true, 1, false)
		if r := v.snapshot(); !r.failedAcknowledgedObservation() || r.CounterErrors == 0 {
			t.Fatal("impossible published counter was hidden", r)
		}
	})
	t.Run("legacy-stale-HTTP", func(t *testing.T) {
		v := &productionProjectionVisibility{}
		now := time.Now()
		v.record(now, now.Add(time.Millisecond), 1, 0, 2, true, 1, false)
		if r := v.snapshot(); r.CounterErrors == 0 || r.qualified() {
			t.Fatal("legacy event-window HTTP counter guard was relaxed", r)
		}
	})
}

func TestProductionAcknowledgedClockUsesReceiptDeadlinesAcrossPollGaps(t *testing.T) {
	completed := func(age, gap time.Duration) *productionProjectionVisibility {
		now := time.Now()
		v := &productionProjectionVisibility{}
		v.report.AcknowledgementClock = true
		v.record(now.Add(-gap), now.Add(-gap+time.Millisecond), 1, 0, 1, true, 1, false)
		v.acknowledgeResult(productionMixedResult{status: 200}, "d4940000-0000-4000-8000-000000000001", "d4940000-0000-4000-8000-000000000002", now.Add(-age), true)
		batch := v.takeAcknowledged(now.Add(-time.Millisecond))
		v.finishAcknowledged(batch, now)
		v.record(now.Add(-time.Millisecond), now, len(batch), 0, 1, true, 1, false)
		v.admission(productionMixedReport{Classes: map[string]productionMixedSummary{
			"phase0_business": {Count: 1, MaxMS: 6000}, "phase1_business": {Count: 1, MaxMS: 6000},
		}})
		if v.snapshot().qualified() {
			t.Fatal("poll gap bypassed final custody reconciliation")
		}
		v.finalizeAcknowledged(time.Now(), 1)
		return v
	}
	for _, gap := range []time.Duration{1013 * time.Millisecond, 2 * time.Second, 6 * time.Second} {
		v := completed(250*time.Millisecond, gap)
		r := v.snapshot()
		if r.failedAcknowledgedObservation() || !r.qualified() || r.MaxGapMS < float64(gap/time.Millisecond) || r.CheckedAcknowledgements != 1 || r.PendingAcknowledgements != 0 {
			t.Fatal("timely individual proof was confused with the legacy sampling bound", r)
		}
		r.AcknowledgementClock = false
		r.AdmissionMS = 0
		if r.qualified() {
			t.Fatal("legacy four-second event-window proof lost its one-second gap bound")
		}
	}
	for _, age := range []time.Duration{5 * time.Second, 5001 * time.Millisecond} {
		r := completed(age, 1013*time.Millisecond).snapshot()
		if !r.failedAcknowledgedObservation() || r.qualified() || r.AcknowledgementErrors == 0 {
			t.Fatal("actual five-second ACK deadline was relaxed", r)
		}
	}
	for _, gap := range []float64{0, -1, math.NaN(), math.Inf(1)} {
		r := completed(250*time.Millisecond, 1013*time.Millisecond).snapshot()
		r.MaxGapMS = gap
		if r.qualified() {
			t.Fatal("invalid observation timing qualified", r)
		}
	}
}

func TestProductionAcknowledgedObservationStopsOnIrreversibleFailure(t *testing.T) {
	base := productionVisibilityReport{AcknowledgementClock: true}
	if base.failedAcknowledgedObservation() {
		t.Fatal("startup without a final report cancelled its traffic")
	}
	base.Samples, base.EligibleSamples, base.Acknowledged, base.MaxGapMS = 10, 2, 500, 600
	if base.failedAcknowledgedObservation() {
		t.Fatal("unfinished final reconciliation cancelled healthy traffic")
	}
	base.MaxGapMS = 1013
	if base.failedAcknowledgedObservation() {
		t.Fatal("sampling cadence replaced the individual ACK deadline")
	}
	for _, kind := range []string{"invisible", "cache", "counter", "query", "ack"} {
		t.Run(kind, func(t *testing.T) {
			r := base
			switch kind {
			case "invisible":
				r.Invisible = 1
			case "cache":
				r.InvalidCaches = 1
			case "counter":
				r.CounterErrors = 1
			case "query":
				r.QueryErrors = 1
			case "ack":
				r.AcknowledgementErrors = 1
			}
			if !r.failedAcknowledgedObservation() {
				t.Fatal("irreversible visibility failure was not stopped", kind, r)
			}
			r.AcknowledgementClock = false
			if r.failedAcknowledgedObservation() {
				t.Fatal("ACK-only guard changed the legacy diagnostic", kind)
			}
		})
	}
}

func TestProductionAcknowledgedClockPollsBeforeFourSeconds(t *testing.T) {
	v := &productionProjectionVisibility{}
	v.report.AcknowledgementClock = true
	now := time.Now()
	v.acknowledgeResult(productionMixedResult{status: 200}, "d4900000-0000-4000-8000-000000000001", "d4900000-0000-4000-8000-000000000002", now.Add(-time.Second), true)
	if batch := v.takeAcknowledged(now); len(batch) != 1 {
		t.Fatal("young ACK was not polled while its visibility deadline still had headroom")
	}
	t.Run("registration-after-poll-start", func(t *testing.T) {
		clock := &productionProjectionVisibility{}
		clock.report.AcknowledgementClock = true
		// Consecutive time.Now calls can be equal on Windows. Model strictly ordered instants.
		registered := time.Now()
		pollStarted := registered.Add(-time.Nanosecond)
		clock.acknowledgeResult(productionMixedResult{status: 200}, "d4900000-0000-4000-8000-000000000001", "d4900000-0000-4000-8000-000000000002", registered, true)
		batch := clock.takeAcknowledged(pollStarted)
		if len(batch) != 0 || clock.snapshot().AcknowledgementErrors != 0 {
			t.Fatal("concurrent registration was mistaken for a backwards clock")
		}
		clock.finishAcknowledgedKeys(batch, nil, time.Now())
		if batch = clock.takeAcknowledged(time.Now()); len(batch) != 1 {
			t.Fatal("concurrent registration was lost on the next poll")
		}
	})
	for _, kind := range []string{"published-before-deadline", "missing-at-deadline", "published-after-deadline", "final-during-pending-probe"} {
		t.Run(kind, func(t *testing.T) {
			clock := &productionProjectionVisibility{}
			clock.report.AcknowledgementClock = true
			at := time.Now().Add(-4500 * time.Millisecond)
			valid := productionMixedResult{status: 200}
			clock.acknowledgeResult(valid, "d4900000-0000-4000-8000-000000000001", "d4900000-0000-4000-8000-000000000002", at, true)
			clock.acknowledgeResult(valid, "d4900000-0000-4000-8000-000000000001", "d4900000-0000-4000-8000-000000000003", at, true)
			batch := clock.takeAcknowledged(at.Add(time.Second))
			clock.finishAcknowledgedKeys(batch, []bool{true, false}, at.Add(1500*time.Millisecond))
			if report := clock.snapshot(); report.CheckedAcknowledgements != 1 || report.PendingAcknowledgements != 1 || report.AcknowledgementErrors != 0 {
				t.Fatal("partial visibility lost custody or rejected a pending receipt", report)
			}
			batch = clock.takeAcknowledged(at.Add(2 * time.Second))
			observed, present := at.Add(4900*time.Millisecond), true
			if kind == "missing-at-deadline" {
				observed, present = at.Add(5*time.Second), false
			} else if kind == "published-after-deadline" {
				observed = at.Add(5 * time.Second)
			} else if kind == "final-during-pending-probe" {
				clock.finalizeAcknowledged(time.Now(), 2)
				observed, present = at.Add(6*time.Second), false
			}
			clock.finishAcknowledgedKeys(batch, []bool{present}, observed)
			report := clock.snapshot()
			if kind == "missing-at-deadline" || kind == "published-after-deadline" {
				if report.AcknowledgementErrors == 0 {
					t.Fatal("five-second visibility deadline was weakened", report)
				}
			} else if report.AcknowledgementErrors != 0 || report.CheckedAcknowledgements != 2 || report.PendingAcknowledgements != 0 {
				t.Fatal("timely receipt or final point proof was rejected", report)
			}
		})
	}
}

func TestProductionAcknowledgedPresenceRejectsMissingAndForeignReceipts(t *testing.T) {
	p, _, at := newPresenceSnapshotFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	publishFixtureSnapshot(t, p)
	one := productionAcknowledgedEvent{device: p.device, event: "d6000000-0000-4000-8000-000000000001", at: time.Now()}
	check := func(f *observabilityFixture, provider string, batch []productionAcknowledgedEvent, wantInvisible int, wantValid bool) {
		t.Helper()
		n, invisible, valid, err := readProductionAcknowledgedPresence(ctx, f, provider, batch)
		if err != nil || n != len(batch) || invisible != wantInvisible || valid != wantValid {
			t.Fatal("key-specific receipt proof changed", n, invisible, valid, err)
		}
	}
	check(p.observabilityFixture, snapshotFixtureHost, []productionAcknowledgedEvent{one}, 0, true)
	for _, kind := range []string{"wrong-device", "missing-event", "wrong-provider", "foreign-organization"} {
		t.Run(kind, func(t *testing.T) {
			key, f, provider := one, p.observabilityFixture, snapshotFixtureHost
			valid := true
			switch kind {
			case "wrong-device":
				key.device = "d4890000-0000-4000-8000-000000000099"
			case "missing-event":
				key.event = "d4890000-0000-4000-8000-000000000099"
			case "wrong-provider":
				provider = "synthetic-missing.example.invalid"
			case "foreign-organization":
				copy := *f
				copy.org = "d4890000-0000-4000-8000-000000000099"
				f = &copy
				valid = false
			}
			check(f, provider, []productionAcknowledgedEvent{key}, 1, valid)
		})
	}
	seedPresenceReadmodel(t, p, at.Add(3*time.Minute), 3, snapshotFixtureHost, "observed", "presence")
	pending := one
	pending.event = "d6000000-0000-4000-8000-000000000003"
	check(p.observabilityFixture, snapshotFixtureHost, []productionAcknowledgedEvent{pending}, 1, true)
	// A lying private header must not turn a receipt without a source into proof.
	ghost := one
	ghost.event = "d4890000-0000-4000-8000-000000000098"
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.event_registry(organization_id,device_id,event_id,occurred_at) VALUES($1,$2,$3,$4)`, p.org, p.device, ghost.event, at); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_presence_snapshots SET source_snapshot=pg_current_snapshot() WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	var included bool
	if err := p.admin.QueryRow(ctx, `SELECT pg_visible_in_snapshot(r.admitted_xid,h.source_snapshot) FROM public.event_registry r JOIN public.readmodel_presence_snapshots h USING(organization_id) WHERE r.organization_id=$1 AND r.device_id=$2 AND r.event_id=$3`, p.org, p.device, ghost.event).Scan(&included); err != nil || !included {
		t.Fatal("ghost control did not enter its lying snapshot", included, err)
	}
	check(p.observabilityFixture, snapshotFixtureHost, []productionAcknowledgedEvent{ghost}, 1, true)
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_presence_snapshots SET valid_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	check(p.observabilityFixture, snapshotFixtureHost, []productionAcknowledgedEvent{one}, 0, false)
	for n, batch := range [][]productionAcknowledgedEvent{make([]productionAcknowledgedEvent, productionAcknowledgementLimit+1), nil} {
		provider := snapshotFixtureHost
		if n == 1 {
			provider = ""
		}
		if _, _, _, err := readProductionAcknowledgedPresence(ctx, nil, provider, batch); err == nil {
			t.Fatal(fmt.Sprintf("malformed bounded observation%d was accepted", n))
		}
	}
}

func TestProductionAcknowledgedFinalReadyUsesReceiptKeysNotEventTime(t *testing.T) {
	p, _, _ := newPresenceSnapshotFixture(t)
	publishFixtureSnapshot(t, p)
	var count atomic.Int64
	count.Store(2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{"items": []any{map[string]any{"id": snapshotFixtureHost, "family": "platform", "observations": count.Load()}}}); err != nil {
			t.Error("fixture HTTP response failed")
		}
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = time.Second
	v := &productionProjectionVisibility{from: time.Now(), provider: snapshotFixtureHost, origin: server.URL, client: client}
	v.report.AcknowledgementClock = true
	for _, id := range []string{"d6000000-0000-4000-8000-000000000001", "d6000000-0000-4000-8000-000000000002"} {
		v.acknowledgeResult(productionMixedResult{status: 200}, p.device, id, time.Now(), true)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Both source timestamps precede the observation start by hours. Real ACK
	// keys, not an event-time rescan of all history, define the remaining proof.
	if ready, err := v.finalReady(ctx, p.observabilityFixture, 2); err != nil || !ready {
		t.Fatal("final ACK proof depended on historical event timestamps", ready, err)
	}
	if r := v.snapshot(); r.CheckedAcknowledgements != 2 || r.PendingAcknowledgements != 0 || !r.FinalAcknowledgementsReconciled || r.AcknowledgementErrors != 0 {
		t.Fatal("final ACK keys were not reconciled", r)
	}
	missing := &productionProjectionVisibility{from: time.Now(), provider: snapshotFixtureHost, origin: server.URL, client: client}
	missing.report.AcknowledgementClock = true
	missing.acknowledgeResult(productionMixedResult{status: 200}, p.device, "d6000000-0000-4000-8000-000000000001", time.Now(), true)
	if ready, err := missing.finalReady(ctx, p.observabilityFixture, 2); ready || err == nil {
		t.Fatal("final proof omitted an expected ACK", ready, err)
	}
	stale := &productionProjectionVisibility{from: time.Now(), provider: snapshotFixtureHost, origin: server.URL, client: client}
	stale.report.AcknowledgementClock = true
	for _, id := range []string{"d6000000-0000-4000-8000-000000000001", "d6000000-0000-4000-8000-000000000002"} {
		stale.acknowledgeResult(productionMixedResult{status: 200}, p.device, id, time.Now(), true)
	}
	count.Store(1)
	if ready, err := stale.finalReady(ctx, p.observabilityFixture, 2); err != nil || ready {
		t.Fatal("stale final HTTP count was accepted", ready, err)
	}
}

func TestProductionAcknowledgedObservationAllowsReadsWithinReceiptDeadline(t *testing.T) {
	for _, delay := range []time.Duration{1100 * time.Millisecond, 2100 * time.Millisecond} {
		t.Run(delay.String(), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				timer := time.NewTimer(delay)
				defer timer.Stop()
				select {
				case <-r.Context().Done():
					return
				case <-timer.C:
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"items":[{"family":"platform","id":"fixture.deadline.test","observations":7}]}`))
			}))
			defer server.Close()
			client, transport := productionVisibilityHTTPClient(true)
			defer transport.CloseIdleConnections()
			v := &productionProjectionVisibility{client: client, origin: server.URL, provider: "fixture.deadline.test"}
			f := &observabilityFixture{a: &App{config: Config{AppURL: server.URL}}, owner: &http.Cookie{Name: "session", Value: "fixture-only"}}
			started := time.Now()
			ack := productionAcknowledgedEvent{at: started.Add(-500 * time.Millisecond)}
			ctx, cancel := productionVisibilityProbeContext(context.Background(), started, true, []productionAcknowledgedEvent{ack})
			defer cancel()
			count, err := v.readHTTP(ctx, f)
			if err != nil || count != 7 {
				t.Fatalf("valid visibility before the receipt deadline was rejected: delay=%s count=%d error=%v", delay, count, err)
			}
			if time.Since(ack.at) >= 5*time.Second {
				t.Fatal("fixture did not retain the strict five-second receipt deadline")
			}
		})
	}
}

func TestProductionAcknowledgedObservationContextRetainsEarliestDeadline(t *testing.T) {
	started := time.Now()
	for _, tc := range []struct {
		name                 string
		acknowledgementClock bool
		ages                 []time.Duration
		budget               time.Duration
	}{
		{"legacy", false, nil, 2 * time.Second},
		{"empty-bounded", true, nil, 5 * time.Second},
		{"young-receipts", true, []time.Duration{500 * time.Millisecond, 100 * time.Millisecond}, 4500 * time.Millisecond},
		{"oldest-first", true, []time.Duration{4600 * time.Millisecond, time.Second}, 400 * time.Millisecond},
		{"oldest-last", true, []time.Duration{time.Second, 4600 * time.Millisecond}, 400 * time.Millisecond},
		{"already-expired", true, []time.Duration{6 * time.Second}, -time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var batch []productionAcknowledgedEvent
			for _, age := range tc.ages {
				batch = append(batch, productionAcknowledgedEvent{at: started.Add(-age)})
			}
			ctx, cancel := productionVisibilityProbeContext(context.Background(), started, tc.acknowledgementClock, batch)
			defer cancel()
			deadline, bounded := ctx.Deadline()
			if !bounded || !deadline.Equal(started.Add(tc.budget)) {
				t.Fatalf("receipt deadline changed: bounded=%t budget=%s want=%s", bounded, deadline.Sub(started), tc.budget)
			}
			if tc.budget < 0 && ctx.Err() != context.DeadlineExceeded {
				t.Fatal("expired receipt received a new observation budget")
			}
		})
	}
	parent, stop := context.WithCancel(context.Background())
	ctx, cancel := productionVisibilityProbeContext(parent, started, true, nil)
	defer cancel()
	stop()
	if ctx.Err() != context.Canceled {
		t.Fatal("observation ignored parent cancellation")
	}
}

func TestProductionAcknowledgedObservationRejectsLateReadsAndHTTPFailures(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable, http.StatusTemporaryRedirect} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if status == http.StatusOK {
					timer := time.NewTimer(time.Second)
					defer timer.Stop()
					select {
					case <-r.Context().Done():
						return
					case <-timer.C:
					}
				}
				w.Header().Set("Location", "/must-not-follow")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"items":[{"family":"platform","id":"fixture.deadline.test","observations":7}]}`))
			}))
			defer server.Close()
			client, transport := productionVisibilityHTTPClient(true)
			defer transport.CloseIdleConnections()
			v := &productionProjectionVisibility{client: client, origin: server.URL, provider: "fixture.deadline.test"}
			v.report.AcknowledgementClock = true
			f := &observabilityFixture{a: &App{config: Config{AppURL: server.URL}}, owner: &http.Cookie{Name: "session", Value: "fixture-only"}}
			started := time.Now()
			at := started
			if status == http.StatusOK {
				at = started.Add(-4800 * time.Millisecond)
			}
			v.acknowledgeResult(productionMixedResult{status: http.StatusOK}, "d5010000-0000-4000-8000-000000000001", "d5010000-0000-4000-8000-000000000002", at, true)
			batch := v.takeAcknowledged(started)
			if len(batch) != 1 {
				t.Fatal("fixture did not track its original receipt")
			}
			ctx, cancel := productionVisibilityProbeContext(context.Background(), started, true, batch)
			defer cancel()
			_, err := v.readHTTP(ctx, f)
			if err == nil {
				t.Fatal("late or failed HTTP proof was accepted")
			}
			failure, ok := err.(*productionVisibilityHTTPFailure)
			if !ok || (status == http.StatusOK && failure.kind != "deadline") ||
				(status != http.StatusOK && failure.status != status) {
				t.Fatal("HTTP failure classification or redirect refusal was lost")
			}
			v.finishAcknowledgedKeys(batch, []bool{false}, time.Now())
			if status == http.StatusOK {
				if report := v.snapshot(); report.AcknowledgementErrors == 0 || !report.failedAcknowledgedObservation() {
					t.Fatal("receipt deadline was extended to accommodate a late read", report)
				}
			}
		})
	}
}
