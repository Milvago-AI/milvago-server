package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Keep generator delay, socket-pool wait and response time separate. None of
// these diagnostic counters changes offered traffic or its acceptance gates.
type productionClientTimings struct {
	mu      sync.Mutex
	stages  [2][3]productionMixedMetric
	missing [2]int
	invalid int
}

type productionClientTimingReport struct {
	Phases  [2]map[string]productionMixedSummary `json:"phases"`
	Missing [2]int                               `json:"attempts_without_connection"`
	Invalid int                                  `json:"invalid_observations"`
}

func (m *productionClientTimings) observe(phase, stage int, elapsed time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if phase < 0 || phase >= len(m.stages) || stage < 0 || stage >= len(m.stages[phase]) || elapsed < 0 {
		m.invalid++
		return
	}
	m.stages[phase][stage].observe(productionMixedResult{status: 200, lag: elapsed})
}

func (m *productionClientTimings) dispatch(phase int, due time.Time) {
	if due.IsZero() {
		m.mu.Lock()
		m.invalid++
		m.mu.Unlock()
		return
	}
	m.observe(phase, 0, time.Since(due))
}

func (m *productionClientTimings) trace(ctx context.Context, phase int) (context.Context, func()) {
	started := time.Now()
	var acquired atomic.Bool
	var wait atomic.Int64
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
		wait.Store(time.Since(started).Nanoseconds())
		acquired.Store(true)
	}})
	var finished sync.Once
	return ctx, func() {
		finished.Do(func() {
			elapsed := time.Since(started)
			if !acquired.Load() {
				m.mu.Lock()
				if phase >= 0 && phase < len(m.missing) {
					m.missing[phase]++
				} else {
					m.invalid++
				}
				m.mu.Unlock()
				return
			}
			connectionWait := time.Duration(wait.Load())
			m.observe(phase, 1, connectionWait)
			m.observe(phase, 2, elapsed-connectionWait)
		})
	}
}

func (m *productionClientTimings) snapshot() productionClientTimingReport {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := productionClientTimingReport{Missing: m.missing, Invalid: m.invalid}
	for phase := range m.stages {
		out.Phases[phase] = make(map[string]productionMixedSummary, 3)
		for stage, name := range []string{"generator_queue", "connection_wait", "response_after_connection"} {
			metric := &m.stages[phase][stage]
			summary := metric.summary
			summary.P95MS, summary.P99MS = metric.percentile(95), metric.percentile(99)
			out.Phases[phase][name] = summary
		}
	}
	return out
}

func TestProductionClientTimingsSeparateWaits(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	entered, release := make(chan struct{}), make(chan struct{})
	var unblock sync.Once
	defer unblock.Do(func() { close(release) })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/first" {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer func() {
		unblock.Do(func() { close(release) })
		server.Close()
	}()
	transport := &http.Transport{MaxConnsPerHost: 1}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	var timings productionClientTimings
	errors := make(chan error, 2)
	request := func(phase int, path string, queued chan struct{}) {
		traceCtx, done := timings.trace(ctx, phase)
		if queued != nil {
			traceCtx = httptrace.WithClientTrace(traceCtx, &httptrace.ClientTrace{GetConn: func(string) { close(queued) }})
		}
		req, err := http.NewRequestWithContext(traceCtx, http.MethodGet, server.URL+path, nil)
		if err == nil {
			var response *http.Response
			response, err = client.Do(req)
			if err == nil {
				_, err = io.Copy(io.Discard, response.Body)
				response.Body.Close()
			}
		}
		done()
		done()
		errors <- err
	}
	go request(0, "/first", nil)
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("first isolated request did not enter")
	}
	queued := make(chan struct{})
	go request(1, "/second", queued)
	select {
	case <-queued:
	case <-ctx.Done():
		t.Fatal("second isolated request did not queue")
	}
	timer := time.NewTimer(60 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("isolated connection wait exceeded its bound")
	}
	unblock.Do(func() { close(release) })
	for range 2 {
		if err := <-errors; err != nil {
			t.Fatal("isolated timing request failed", err)
		}
	}
	timings.dispatch(1, time.Now().Add(-200*time.Millisecond))
	report := timings.snapshot()
	wait := report.Phases[1]["connection_wait"]
	response := report.Phases[1]["response_after_connection"]
	if report.Invalid != 0 || report.Missing != [2]int{} || wait.Count != 1 || wait.MaxMS < 40 || response.Count != 1 || response.MaxMS >= wait.MaxMS || report.Phases[1]["generator_queue"].MaxMS < 200 {
		t.Fatal("connection, response and generator waits were conflated", report)
	}
}
