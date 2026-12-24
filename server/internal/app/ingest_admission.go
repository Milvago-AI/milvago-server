package app

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
)

const ingestPendingPerClass = 256
const ingestHTTPPerClass = 64
const ingestHTTPWaitersPerClass = 64
const ingestHTTPRequestWait = time.Second

type ingestAdmission struct {
	once                                            sync.Once
	mu                                              sync.Mutex
	deviceWaiters                                   map[string]chan struct{}
	devices                                         map[string]struct{}
	business, technical                             chan struct{}
	businessPending, technicalPending               chan struct{}
	businessRequests, technicalRequests             chan struct{}
	businessRequestWaiters, technicalRequestWaiters chan struct{}
	httpQueued, httpRejected, httpTimedOut          [2]atomic.Uint64
}

func ingestBusy() error {
	return apiError{503, "ingest_busy", "Ingestion is busy. Retry this batch."}
}

func deviceWorkload(route string) (managed, technical bool) {
	switch route {
	case routeV2Events, "/v1/discovery/reports", "/v2/events/complete":
		return true, false
	case "/v2/heartbeat", "/v1/inventory", "/v3/enforcement", "/v4/dlp/enforcement", "/v2/update/status":
		return true, true
	default:
		return false, false
	}
}

func (a *ingestAdmission) initialize(capacity int) {
	a.initializeSplit(capacity-capacity/2, capacity/2)
}

func (a *ingestAdmission) initializeSplit(business, technical int) {
	a.once.Do(func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		// Split the existing budget: technical traffic cannot take every event
		// slot, and a slow event backlog cannot consume every heartbeat slot.
		a.business = make(chan struct{}, max(1, business))
		a.technical = make(chan struct{}, max(1, technical))
		a.businessPending = make(chan struct{}, ingestPendingPerClass)
		a.technicalPending = make(chan struct{}, ingestPendingPerClass)
		a.businessRequests = make(chan struct{}, ingestHTTPPerClass)
		a.technicalRequests = make(chan struct{}, ingestHTTPPerClass)
		a.businessRequestWaiters = make(chan struct{}, ingestHTTPWaitersPerClass)
		a.technicalRequestWaiters = make(chan struct{}, ingestHTTPWaitersPerClass)
		a.devices = make(map[string]struct{})
		a.deviceWaiters = make(map[string]chan struct{})
	})
}

func (a *App) workloadCapacity() int {
	capacity := int(a.eventDatabase().Config().MaxConns)
	if a.ingestDB == nil {
		return max(1, capacity-2)
	}
	return capacity
}

// Bound payload processing as well as database waiters. The device middleware
// takes this permit before decoding a body, without acquiring a connection.
func (a *ingestAdmission) enterRequest(ctx context.Context, technical bool, capacity int) (func(), error) {
	a.initialize(capacity)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	slots, waiters, class := a.businessRequests, a.businessRequestWaiters, 0
	if technical {
		slots = a.technicalRequests
		waiters, class = a.technicalRequestWaiters, 1
	}
	select {
	case slots <- struct{}{}:
	default:
		// Keep the payload-processing ceiling. Brief bursts wait without a
		// decoded body or database connection, inside a separate finite queue.
		select {
		case waiters <- struct{}{}:
		default:
			a.httpRejected[class].Add(1)
			return nil, ingestBusy()
		}
		defer func() { <-waiters }()
		a.httpQueued[class].Add(1)
		wait, cancel := context.WithTimeout(ctx, ingestHTTPRequestWait)
		defer cancel()
		select {
		case slots <- struct{}{}:
		case <-wait.Done():
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			a.httpTimedOut[class].Add(1)
			return nil, ingestBusy()
		}
	}
	if err := ctx.Err(); err != nil {
		<-slots
		return nil, err
	}
	var once sync.Once
	return func() { once.Do(func() { <-slots }) }, nil
}

type ingestHTTPRequestStats struct {
	Active, Waiting, Limit, WaitingLimit int
	Waited, Rejected, TimedOut           uint64
}

func (a *ingestAdmission) httpSnapshot(technical bool) ingestHTTPRequestStats {
	a.mu.Lock()
	slots, waiters, class := a.businessRequests, a.businessRequestWaiters, 0
	if technical {
		slots, waiters, class = a.technicalRequests, a.technicalRequestWaiters, 1
	}
	result := ingestHTTPRequestStats{Active: len(slots), Waiting: len(waiters), Limit: cap(slots), WaitingLimit: cap(waiters)}
	a.mu.Unlock()
	result.Waited, result.Rejected, result.TimedOut = a.httpQueued[class].Load(), a.httpRejected[class].Load(), a.httpTimedOut[class].Load()
	return result
}

func (a *ingestAdmission) snapshot(technical bool) (active, pending, limit int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if technical {
		return len(a.technical), len(a.technicalPending), cap(a.technical)
	}
	return len(a.business), len(a.businessPending), cap(a.business)
}

func (a *App) registerIngestAdmissionMetrics() {
	for _, class := range []struct {
		name      string
		technical bool
	}{{"business", false}, {"technical", true}} {
		for _, metric := range []struct {
			name, help string
			value      func(int, int, int) int
		}{
			{"active", "Class permits held, including requests acquiring a database connection.", func(active, pending, limit int) int { return active }},
			{"pending", "Admitted requests including active work and requests waiting without a connection.", func(active, pending, limit int) int { return pending }},
			{"limit", "Maximum simultaneous class permits in this API process.", func(active, pending, limit int) int { return limit }},
		} {
			a.metrics.registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "milvago_ingest_admission_" + metric.name, Help: metric.help, ConstLabels: prometheus.Labels{"class": class.name}}, func() float64 {
				active, pending, limit := a.ingestAdmission.snapshot(class.technical)
				return float64(metric.value(active, pending, limit))
			}))
		}
		for _, metric := range []struct {
			name, help string
			counter    bool
			value      func(ingestHTTPRequestStats) float64
		}{
			{"http_active", "Payload-processing permits held before HTTP response completion.", false, func(s ingestHTTPRequestStats) float64 { return float64(s.Active) }},
			{"http_waiting", "Requests waiting before payload decoding without a database connection.", false, func(s ingestHTTPRequestStats) float64 { return float64(s.Waiting) }},
			{"http_limit", "Maximum simultaneous payload-processing permits per traffic class.", false, func(s ingestHTTPRequestStats) float64 { return float64(s.Limit) }},
			{"http_waiting_limit", "Maximum requests queued before payload decoding per traffic class.", false, func(s ingestHTTPRequestStats) float64 { return float64(s.WaitingLimit) }},
			{"http_waited_total", "Requests queued before a payload-processing permit became available.", true, func(s ingestHTTPRequestStats) float64 { return float64(s.Waited) }},
			{"http_queue_rejected_total", "Requests rejected because the bounded pre-decode waiting queue was full.", true, func(s ingestHTTPRequestStats) float64 { return float64(s.Rejected) }},
			{"http_wait_timeouts_total", "Requests rejected after their bounded pre-decode wait expired.", true, func(s ingestHTTPRequestStats) float64 { return float64(s.TimedOut) }},
		} {
			value := func() float64 { return metric.value(a.ingestAdmission.httpSnapshot(class.technical)) }
			if metric.counter {
				a.metrics.registry.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "milvago_ingest_admission_" + metric.name, Help: metric.help, ConstLabels: prometheus.Labels{"class": class.name}}, value))
			} else {
				a.metrics.registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "milvago_ingest_admission_" + metric.name, Help: metric.help, ConstLabels: prometheus.Labels{"class": class.name}}, value))
			}
		}
	}
}

// A report and a heartbeat from the same installation can overlap briefly.
// Reserve at most one waiting request in the existing pending budget. It
// holds neither a transaction slot nor a connection. A mixed heartbeat
// batch must never wait for one device while already reserving others.
const ingestDeviceWait = 100 * time.Millisecond

func (a *ingestAdmission) reserveDevice(ctx, request context.Context, key string, mayWait bool) error {
	a.mu.Lock()
	if _, busy := a.devices[key]; !busy {
		a.devices[key] = struct{}{}
		a.mu.Unlock()
		return nil
	}
	if !mayWait || a.deviceWaiters[key] != nil {
		a.mu.Unlock()
		return ingestBusy()
	}
	ready := make(chan struct{})
	a.deviceWaiters[key] = ready
	a.mu.Unlock()

	timer := time.NewTimer(ingestDeviceWait)
	defer timer.Stop()
	var err error
	select {
	case <-ready:
	case <-ctx.Done():
		err = ctx.Err()
	case <-request.Done():
		err = request.Err()
	case <-timer.C:
		err = ingestBusy()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.deviceWaiters, key)
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = request.Err()
	}
	if err != nil {
		// A concurrent release can already have handed off ownership. In
		// that case this waiter is responsible for returning the reservation.
		select {
		case <-ready:
			delete(a.devices, key)
		default:
		}
	}
	return err
}

// Called once per reservation with mu held. Leave the key reserved until
// the waiter accepts the handoff so that another caller cannot overtake it.
func (a *ingestAdmission) releaseDeviceLocked(key string) {
	if ready := a.deviceWaiters[key]; ready != nil {
		close(ready)
	} else {
		delete(a.devices, key)
	}
}

func (a *ingestAdmission) acquire(ctx context.Context, key string, technical bool, capacity int) (func(), error) {
	a.initialize(capacity)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	slots, pending := a.business, a.businessPending
	if technical {
		slots, pending = a.technical, a.technicalPending
	}
	select {
	case pending <- struct{}{}:
	default:
		return nil, ingestBusy()
	}
	if err := a.reserveDevice(ctx, ctx, key, true); err != nil {
		<-pending
		return nil, err
	}
	forget := func() { a.mu.Lock(); a.releaseDeviceLocked(key); a.mu.Unlock(); <-pending }
	select {
	case slots <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-slots
			forget()
			return nil, err
		}
		var once sync.Once
		return func() { once.Do(func() { <-slots; forget() }) }, nil
	case <-ctx.Done():
		forget()
		return nil, ctx.Err()
	}
}

func (a *App) workloadTransaction(ctx context.Context, org, device string, technical bool) (pgx.Tx, error) {
	capacity := a.workloadCapacity()
	// Waiting requests hold no database connection. A finite deadline and queue
	// bound memory even when thousands of devices retry during an outage.
	wait, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	release, err := a.ingestAdmission.acquire(wait, org+"/"+device, technical, capacity)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ingestBusy()
	}
	tx, err := a.eventTransaction(wait, org)
	if err != nil {
		release()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ingestBusy()
	}
	// The original wrapper releases the global slot. This outer wrapper also
	// returns the device and class permits on every commit/rollback path.
	return &eventTx{Tx: tx, release: release}, nil
}
