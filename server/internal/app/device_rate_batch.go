package app

import (
	"context"
	_ "embed"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
)

//go:embed device_rate_batch.sql
var deviceRateBatchSQL string

const deviceRateBatchSize = 64
const deviceRatePending = 256

var errDeviceRateClosed = errors.New("device admission is closed")
var errDeviceRateQueueFull = errors.New("bounded device work queue is full")

type deviceRateRequest struct {
	ctx                  context.Context
	organization, device string
	digest               []byte
	route                string
	result               chan deviceRateResult
	heartbeat            *heartbeatWork
}

type deviceRateResult struct {
	value int16
	err   error
}

type deviceRateConsumer func(context.Context, string, []deviceRateRequest) ([]int16, error)

func newDeviceRateDatabaseBatcher(pool *pgxpool.Pool) *deviceRateBatcher {
	workers := 2
	if pool.Config().MaxConns == maxAPIControlConnections {
		// Use the measured quota configuration at the largest control pool size.
		workers = 3
	}
	return newDeviceRateBatcherWithWorkers(workers, func(ctx context.Context, org string, requests []deviceRateRequest) ([]int16, error) {
		devices, digests, routes := make([]string, len(requests)), make([][]byte, len(requests)), make([]string, len(requests))
		for i, request := range requests {
			devices[i], digests[i], routes[i] = request.device, request.digest, request.route
		}
		var results []int16
		err := guardedDatabaseQueryRow(ctx, pool, `SELECT public.consume_device_rate_batch($1,$2,$3,$4)`, org, devices, digests, routes).Scan(&results)
		return results, err
	})
}

// Only lifecycle-owned workers execute SQL. Individual HTTP cancellations must
// never roll back admissions belonging to unrelated requests in the same group.
type deviceRateBatcher struct {
	mu       sync.Mutex
	closed   bool
	queue    chan deviceRateRequest
	cancel   context.CancelFunc
	done     sync.WaitGroup
	consume  deviceRateConsumer
	active   atomic.Int64
	batches  atomic.Uint64
	requests atomic.Uint64
	failures atomic.Uint64
	overload atomic.Uint64
}

func newDeviceRateBatcher(consume deviceRateConsumer) *deviceRateBatcher {
	return newDeviceRateBatcherWithWorkers(2, consume)
}

func newDeviceRateBatcherWithWorkers(workers int, consume deviceRateConsumer) *deviceRateBatcher {
	ctx, cancel := context.WithCancel(context.Background())
	b := &deviceRateBatcher{queue: make(chan deviceRateRequest, deviceRatePending), cancel: cancel, consume: consume}
	for range workers {
		b.done.Go(func() { b.run(ctx) })
	}
	return b
}

func (b *deviceRateBatcher) close() {
	b.mu.Lock()
	if !b.closed {
		b.closed = true
		b.cancel()
		close(b.queue)
	}
	b.mu.Unlock()
	b.done.Wait()
}

func (b *deviceRateBatcher) submit(ctx context.Context, org, device string, digest []byte, route string) (int16, error) {
	return b.submitWork(ctx, org, device, digest, route, nil, nil)
}

func (b *deviceRateBatcher) submitWork(ctx context.Context, org, device string, digest []byte, route string, heartbeat *heartbeatWork, queued func()) (int16, error) {
	if !readmodelUUIDPattern.MatchString(org) || !readmodelUUIDPattern.MatchString(device) || len(digest) != 32 || len(route) < 1 || len(route) > 64 {
		return 0, errors.New("invalid device admission descriptor")
	}
	request := deviceRateRequest{ctx: ctx, organization: org, device: device, digest: append([]byte(nil), digest...), route: route, result: make(chan deviceRateResult, 1), heartbeat: heartbeat}
	// Closing the queue and accepting work share a gate, so shutdown cannot leave
	// a newly accepted request behind workers that have already drained it.
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return 0, errDeviceRateClosed
	}
	if err := ctx.Err(); err != nil {
		b.mu.Unlock()
		return 0, err
	}
	select {
	case b.queue <- request:
		b.mu.Unlock()
		// Decoded heartbeat state now occupies a slot in the bounded group queue.
		if queued != nil {
			queued()
		}
	default:
		b.mu.Unlock()
		b.overload.Add(1)
		return 0, errDeviceRateQueueFull
	}
	select {
	case result := <-request.result:
		return result.value, result.err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (b *deviceRateBatcher) run(ctx context.Context) {
	for first := range b.queue {
		frame := make([]deviceRateRequest, 1, deviceRateBatchSize)
		frame[0] = first
		timer := time.NewTimer(500 * time.Microsecond)
	collect:
		for len(frame) < deviceRateBatchSize {
			select {
			case next, open := <-b.queue:
				if !open {
					break collect
				}
				frame = append(frame, next)
			case <-timer.C:
				break collect
			case <-ctx.Done():
				break collect
			}
		}
		timer.Stop()
		// Tenant groups preserve first arrival order. Both the number of groups
		// and all retained requests remain bounded by this frame's 64 entries.
		groups := make([][]deviceRateRequest, 0, len(frame))
		indexes := make(map[string]int, len(frame))
		for _, request := range frame {
			index, exists := indexes[request.organization]
			if !exists {
				index = len(groups)
				indexes[request.organization] = index
				groups = append(groups, nil)
			}
			groups[index] = append(groups[index], request)
		}
		for _, group := range groups {
			active := make([]deviceRateRequest, 0, len(group))
			for _, request := range group {
				err := request.ctx.Err()
				if ctx.Err() != nil {
					err = errDeviceRateClosed
				}
				if err != nil {
					request.result <- deviceRateResult{err: err}
				} else {
					active = append(active, request)
				}
			}
			if len(active) == 0 {
				continue
			}
			work, cancel := context.WithTimeout(ctx, 2*time.Second)
			b.active.Add(1)
			b.batches.Add(1)
			b.requests.Add(uint64(len(active)))
			results, err := b.consume(work, active[0].organization, active)
			b.active.Add(-1)
			cancel()
			if err == nil {
				if len(results) != len(active) {
					err = errors.New("invalid device admission batch response")
				} else {
					for _, value := range results {
						if value < -1 || value > 1 {
							err = errors.New("invalid device admission batch result")
							break
						}
					}
				}
			}
			if err != nil {
				b.failures.Add(1)
			}
			for i, request := range active {
				result := deviceRateResult{err: err}
				if err == nil {
					result.value = results[i]
				}
				request.result <- result
			}
		}
	}
}

func (a *App) registerDeviceRateMetrics() {
	a.registerDeviceBatchMetrics(a.deviceRates, "milvago_device_admission")
}

func (a *App) registerDeviceBatchMetrics(b *deviceRateBatcher, prefix string) {
	a.metrics.registry.MustRegister(
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: prefix + "_pending", Help: "Requests waiting in this API process's bounded device work queue."}, func() float64 { return float64(len(b.queue)) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: prefix + "_active", Help: "Device work groups currently using or acquiring a database connection."}, func() float64 { return float64(b.active.Load()) }),
	)
	for _, metric := range []struct {
		name, help string
		value      *atomic.Uint64
	}{
		{"batches", "Device work groups attempted in this API process.", &b.batches},
		{"requests", "Individual requests submitted to device work groups.", &b.requests},
		{"failed_batches", "Groups whose consumer returned an error; no request in these groups is acknowledged as successful.", &b.failures},
		{"overload", "Requests rejected because the bounded device work queue is full.", &b.overload},
	} {
		a.metrics.registry.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{Name: prefix + "_" + metric.name + "_total", Help: metric.help}, func() float64 { return float64(metric.value.Load()) }))
	}
}
