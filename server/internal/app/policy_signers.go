package app

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// Slow signing starts only after the request has released its database
// transaction. Bound both the CPU budget and the memory held by waiters.
type signingPool struct {
	workers                     chan struct{}
	mu                          sync.Mutex
	maxWaiting, waiting, charge int
	maxWait                     time.Duration
	queued, refused             atomic.Uint64
}

func newSigningPool(workers, waiting int, maxWait time.Duration) *signingPool {
	return &signingPool{workers: make(chan struct{}, workers), maxWaiting: waiting, maxWait: maxWait}
}

const maxPolicyBytes = 384 << 10

// The byte budget is independent of CPU capacity and request count.
// Large policies still compete for at most six full reservations.
// A catalog always costs one full reservation, regardless of header size.
const signingQueueBudget = 6 * maxPolicyBytes

// Keep six seconds of the initial client budget for TLS, signing,
// authorization checks and delivery. A shorter parent deadline still wins.
var policySigners = signingPoolForHost(runtime.GOMAXPROCS(0))

// Size the shared pool once at startup. Never replace a live semaphore.
// Permit a third signer only if at least three other Go execution slots
// remain for TLS, request processing and database work. Do not extend
// the queue deadline or byte budget to admit a larger first-contact wave.
func signingPoolForHost(procs int) *signingPool {
	if procs >= 6 {
		return newSigningPool(3, 77, 14*time.Second)
	}
	return newSigningPool(2, 62, 14*time.Second)
}

func (pool *signingPool) backlog() (int, int) {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	return pool.waiting, pool.charge
}

func (pool *signingPool) acquire(ctx context.Context) error {
	return pool.acquireSized(ctx, maxPolicyBytes, false)
}

func (pool *signingPool) acquireSized(ctx context.Context, size int, initial bool) error {
	if size < 1 || size > maxPolicyBytes {
		return errV5
	}
	if ctx.Err() != nil {
		return errPolicyPending
	}
	select {
	case pool.workers <- struct{}{}:
		return nil
	default:
	}
	pool.mu.Lock()
	if pool.waiting >= pool.maxWaiting || size > signingQueueBudget-pool.charge {
		pool.mu.Unlock()
		pool.refused.Add(1)
		return errPolicyPending
	}
	pool.waiting++
	pool.charge += size
	pool.queued.Add(1)
	pool.mu.Unlock()
	defer func() {
		pool.mu.Lock()
		pool.waiting--
		pool.charge -= size
		pool.mu.Unlock()
	}()
	// Refreshes and catalogs have shorter client deadlines than first contact.
	limit := pool.maxWait
	if !initial {
		limit = min(limit, 5*time.Second)
	}
	wait, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	select {
	case pool.workers <- struct{}{}:
		if wait.Err() == nil {
			return nil
		}
		pool.release()
	case <-wait.Done():
	}
	pool.refused.Add(1)
	return errPolicyPending
}

func (pool *signingPool) release() { <-pool.workers }
