package app

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const productionMixedAgentQueueCapacity = 4096

type productionMixedJob struct {
	phase, device, index int
	business             bool
	health               bool
	healthOnly           bool
	control              int
	due                  time.Time
}

type productionMixedAgentQueue struct {
	input    chan productionMixedJob
	ready    <-chan productionMixedJob
	credits  chan struct{}
	finished chan int
	mu       sync.Mutex
	closed   bool
}

// One watch loop sends requests successively for its credential. Retain a
// global4096-request queue and let unrelated credentials use the same workers.
func newProductionMixedAgentQueue() *productionMixedAgentQueue {
	q := &productionMixedAgentQueue{
		input:    make(chan productionMixedJob, productionMixedAgentQueueCapacity),
		credits:  make(chan struct{}, productionMixedAgentQueueCapacity),
		finished: make(chan int, 384),
	}
	ready := make(chan productionMixedJob)
	q.ready = ready
	go q.dispatch(ready)
	return q
}

func (q *productionMixedAgentQueue) dispatch(output chan productionMixedJob) {
	defer close(output)
	var busy [8000]bool
	var pending [8000][]productionMixedJob
	var ring [productionMixedAgentQueueCapacity]productionMixedJob
	head, count, outstanding := 0, 0, 0
	enqueue := func(work productionMixedJob) {
		if count == len(ring) {
			panic("mixed agent queue exceeded its global credit bound")
		}
		ring[(head+count)%len(ring)] = work
		count++
	}
	input := q.input
	for input != nil || outstanding != 0 {
		var ready chan productionMixedJob
		var next productionMixedJob
		if count != 0 {
			ready, next = output, ring[head]
		}
		select {
		case work, ok := <-input:
			if !ok {
				input = nil
				continue
			}
			outstanding++
			if busy[work.device] {
				pending[work.device] = append(pending[work.device], work)
			} else {
				busy[work.device] = true
				enqueue(work)
			}
		case ready <- next:
			ring[head] = productionMixedJob{}
			head = (head + 1) % len(ring)
			count--
		case device := <-q.finished:
			outstanding--
			if len(pending[device]) == 0 {
				busy[device] = false
				continue
			}
			enqueue(pending[device][0])
			pending[device][0] = productionMixedJob{}
			pending[device] = pending[device][1:]
			if len(pending[device]) == 0 {
				pending[device] = nil
			}
		}
	}
}

// Policy, heartbeat, catalogue and queued health follow the current watch order.
// The independent business arrival stream keeps its original offered schedule.
func productionMixedTechnicalCycle(index, phase int, due time.Time, options productionMixedOptions) (work [4]productionMixedJob, count int) {
	if phase < 0 || phase > 1 || index < 0 || index >= productionMixedMaxPhaseTicks*32 {
		return work, 0
	}
	base := productionMixedJob{device: index % 8000, index: index, phase: phase, due: due}
	if options.AgentControls && productionAgentControlDue(index, productionAgentPolicy) {
		work[count] = base
		work[count].control = productionAgentPolicy
		count++
	}
	health := options.WithHealth && productionEnduranceHealthDue(index, options.healthRounds())
	work[count] = base
	work[count].health = health && !options.SeparateHealth
	count++
	if options.AgentControls && productionAgentControlDue(index, productionAgentCatalogue) {
		work[count] = base
		work[count].control = productionAgentCatalogue
		count++
	}
	if health && options.SeparateHealth {
		work[count] = base
		work[count].health, work[count].healthOnly = true, true
		count++
	}
	return work, count
}

func (q *productionMixedAgentQueue) offer(work productionMixedJob) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || work.device < 0 || work.device >= 8000 {
		return false
	}
	select {
	case q.credits <- struct{}{}:
	default:
		return false
	}
	select {
	case q.input <- work:
		return true
	default:
		<-q.credits
		return false
	}
}

func (q *productionMixedAgentQueue) started() { <-q.credits }

func (q *productionMixedAgentQueue) complete(device int) {
	if q.finished != nil {
		q.finished <- device
	}
}

func (q *productionMixedAgentQueue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.closed {
		q.closed = true
		close(q.input)
	}
}

func TestProductionAgentQueueSerializesCredentialsWithoutBlockingOthers(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var admission ingestAdmission
	var rejected atomic.Int32
	started, unrelated := make(chan struct{}), make(chan struct{})
	releaseFirst := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseFirst) }) }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		device := r.URL.Path
		permit, err := admission.acquire(r.Context(), device, true, 16)
		if err != nil {
			rejected.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		defer permit()
		if device == "/0" && r.Header.Get("X-Fixture-Index") == "0" {
			close(started)
			select {
			case <-releaseFirst:
			case <-r.Context().Done():
				return
			}
		}
		if device == "/1" {
			close(unrelated)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	defer release()
	client := &http.Client{Timeout: 2 * time.Second}
	q := newProductionMixedAgentQueue()
	var workers sync.WaitGroup
	var completed atomic.Int32
	for range 2 {
		workers.Go(func() {
			for work := range q.ready {
				q.started()
				func() {
					defer q.complete(work.device)
					request, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%s/%d", server.URL, work.device), nil)
					if err != nil {
						return
					}
					request.Header.Set("X-Fixture-Index", fmt.Sprint(work.index))
					response, err := client.Do(request)
					if err == nil {
						_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
						response.Body.Close()
						if response.StatusCode == http.StatusOK {
							completed.Add(1)
						}
					}
				}()
			}
		})
	}
	defer func() { release(); q.close(); workers.Wait() }()
	if !q.offer(productionMixedJob{device: 0, index: 0}) {
		t.Fatal("first work was rejected")
	}
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("first controlled request did not enter real admission")
	}
	if !q.offer(productionMixedJob{device: 0, index: 1}) || !q.offer(productionMixedJob{device: 1, index: 2}) {
		t.Fatal("bounded independent work was rejected")
	}
	select {
	case <-unrelated:
	case <-ctx.Done():
		t.Fatal("one blocked credential starved another device")
	}
	release()
	q.close()
	workers.Wait()
	if rejected.Load() != 0 || completed.Load() != 3 {
		t.Fatalf("same-credential requests overlapped: admission_rejections=%d completed=%d expected=3", rejected.Load(), completed.Load())
	}
}

func TestProductionAgentQueueBoundsOfferedWorkAndRejectsInvalidDevices(t *testing.T) {
	q := newProductionMixedAgentQueue()
	for _, device := range []int{-1, 8000, 1000000} {
		if q.offer(productionMixedJob{device: device}) {
			t.Fatal("invalid device admitted")
		}
	}
	for index := range productionMixedAgentQueueCapacity {
		if !q.offer(productionMixedJob{device: 0, index: index}) {
			t.Fatal("bounded work was dropped before capacity")
		}
	}
	if q.offer(productionMixedJob{device: 1}) || len(q.credits) != productionMixedAgentQueueCapacity {
		t.Fatal("more than4096 requests were queued")
	}
	q.close()
	count := 0
	for work := range q.ready {
		q.started()
		q.complete(work.device)
		count++
	}
	if count != productionMixedAgentQueueCapacity || len(q.credits) != 0 {
		t.Fatal("queued work or credits were lost", count, len(q.credits))
	}
}

func TestProductionAgentQueuePreservesPerDeviceOrder(t *testing.T) {
	q := newProductionMixedAgentQueue()
	for index := range 600 {
		if !q.offer(productionMixedJob{device: index % 3, index: index}) {
			t.Fatal("bounded ordered work rejected")
		}
	}
	q.close()
	last := [3]int{-3, -2, -1}
	count := 0
	for work := range q.ready {
		q.started()
		if work.index != last[work.device]+3 {
			t.Fatal("credential FIFO order changed")
		}
		last[work.device] = work.index
		q.complete(work.device)
		count++
	}
	if count != 600 {
		t.Fatal("ordered work was lost")
	}
}

func TestProductionAgentQueueCloseIsIdempotentAndRefusesNewWork(t *testing.T) {
	q := newProductionMixedAgentQueue()
	q.close()
	q.close()
	if q.offer(productionMixedJob{}) {
		t.Fatal("closed queue accepted work")
	}
	select {
	case _, ok := <-q.ready:
		if ok {
			t.Fatal("empty closed queue emitted work")
		}
	case <-time.After(time.Second):
		t.Fatal("empty closed queue did not stop")
	}
}

func TestProductionAgentCycleKeepsCurrentWatchRequestOrder(t *testing.T) {
	due := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	options := productionMixedOptions{WithHealth: true, SeparateHealth: true, AgentControls: true, HealthRounds: 6}
	work, count := productionMixedTechnicalCycle(0, 1, due, options)
	if count != 4 || work[0].control != productionAgentPolicy || work[1].control != 0 || work[1].health || work[2].control != productionAgentCatalogue || !work[3].healthOnly || !work[3].health {
		t.Fatal("technical requests no longer follow policy/heartbeat/catalogue/health")
	}
	for _, item := range work {
		if item.device != 0 || item.index != 0 || item.phase != 1 || !item.due.Equal(due) || item.business {
			t.Fatal("technical request identity, arrival or class changed")
		}
	}
	if work, count := productionMixedTechnicalCycle(1, 0, due, options); count != 1 || work[0].control != 0 || work[0].health {
		t.Fatal("non-due control or health request was created")
	}
	if work, count := productionMixedTechnicalCycle(48000, 0, due, options); count != 3 || work[0].control != productionAgentPolicy || !work[2].healthOnly {
		t.Fatal("thirty-second cycle duplicated the sixty-second catalogue")
	}
	if work, count := productionMixedTechnicalCycle(0, 0, due, productionMixedOptions{WithHealth: true}); count != 1 || !work[0].health || work[0].healthOnly {
		t.Fatal("legacy piggyback qualification changed")
	}
	for _, point := range [][2]int{{-1, 0}, {productionMixedMaxPhaseTicks * 32, 0}, {0, -1}, {0, 2}} {
		if _, count := productionMixedTechnicalCycle(point[0], point[1], due, options); count != 0 {
			t.Fatal("unbounded technical cycle admitted")
		}
	}
}
