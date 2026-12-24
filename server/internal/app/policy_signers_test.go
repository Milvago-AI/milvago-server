package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func waitSigningQueue(t *testing.T, p *signingPool) {
	t.Helper()
	until := time.Now().Add(4 * time.Second)
	for {
		if waiting, _ := p.backlog(); waiting > 0 {
			return
		}
		if time.Now().After(until) {
			t.Fatal("missing queued signer")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSigningPool(t *testing.T) {
	for _, cancelQueued := range []bool{false, true} {
		pool := newSigningPool(1, 1, 5*time.Second)
		if err := pool.acquire(t.Context()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		ready := make(chan error, 1)
		go func() { ready <- pool.acquire(ctx) }()
		waitSigningQueue(t, pool)
		if err := pool.acquire(t.Context()); !errors.Is(err, errPolicyPending) {
			t.Fatal("unbounded backlog", err)
		}
		if cancelQueued {
			cancel()
			if err := <-ready; !errors.Is(err, errPolicyPending) {
				t.Fatal("cancelled signer admitted")
			}
			pool.release()
		} else {
			pool.release()
			if err := <-ready; err != nil {
				t.Fatal(err)
			}
			pool.release()
			cancel()
		}
		if err := pool.acquire(ctx); !errors.Is(err, errPolicyPending) {
			t.Fatal("cancelled request accepted")
		}
		if waiting, charge := pool.backlog(); pool.queued.Load() != 1 || pool.refused.Load() != map[bool]uint64{true: 2, false: 1}[cancelQueued] ||
			len(pool.workers) != 0 || waiting != 0 || charge != 0 {
			t.Fatal("signing slot or accounting leak")
		}
	}
	pool := newSigningPool(1, 1, time.Millisecond)
	if err := pool.acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := pool.acquire(t.Context()); !errors.Is(err, errPolicyPending) {
		t.Fatal("expired waiter accepted")
	}
	pool.release()
	if err := pool.acquire(t.Context()); err != nil {
		t.Fatal("no capacity after timeout")
	}
	pool.release()
}

func TestCatalogSigningCacheDuringBurst(t *testing.T) {
	issuer, err := newPolicyIssuer("catalog-test", "keys1", []byte("synthetic-policy-material-000001"))
	if err != nil {
		t.Fatal(err)
	}
	header := []byte("synthetic catalog")
	proof, err := issuer.signCatalog(t.Context(), 1, header)
	if err != nil || len(proof) == 0 {
		t.Fatal(err)
	}
	for range cap(policySigners.workers) {
		if err := policySigners.acquire(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer policySigners.release()
	}
	before := policySigners.queued.Load()
	cached, err := issuer.signCatalog(t.Context(), 1, header)
	if err != nil || string(cached) != string(proof) || policySigners.queued.Load() != before {
		t.Fatal("cache hit entered signing queue")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := issuer.signCatalog(ctx, 2, header); !errors.Is(err, errPolicyPending) {
		t.Fatal("cancelled catalog signed")
	}
}

func TestSigningPoolMetrics(t *testing.T) {
	token := randomToken()
	h := testMetricsApp(token).Handler()
	if res := scrape(h, randomToken()); res.Code != 401 || strings.Contains(res.Body.String(), "milvago_signing_") {
		t.Fatal("unprivileged metrics response")
	}
	res := scrape(h, token)
	if res.Code != 200 {
		t.Fatal("missing process metrics")
	}
	body := res.Body.String()
	for _, name := range []string{"milvago_signing_queued_total", "milvago_signing_refused_total", "milvago_signing_waiting", "milvago_signing_reserved_bytes"} {
		if !strings.Contains(body, "\n"+name+" ") || strings.Contains(body, name+"{") {
			t.Fatalf("expected unlabeled process counter %s", name)
		}
	}
}

func TestSigningPoolBudget(t *testing.T) {
	for _, tc := range []struct {
		name           string
		requests, size int
	}{
		{"small", policySigners.maxWaiting, 4096},
		{"full", 6, 384 << 10},
		{"exact", 24, 96 << 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pool := newSigningPool(cap(policySigners.workers), policySigners.maxWaiting, policySigners.maxWait)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				for _, bad := range []int{-1, 0, (384 << 10) + 1} {
					if !errors.Is(pool.acquireSized(ctx, bad, true), errV5) {
						t.Fatal("invalid size admitted")
					}
				}
				for range cap(pool.workers) {
					if err := pool.acquire(ctx); err != nil {
						t.Fatal(err)
					}
					defer pool.release()
				}
				done := make(chan error, tc.requests)
				for range tc.requests {
					go func() { done <- pool.acquireSized(ctx, tc.size, true) }()
				}
				synctest.Wait()
				if n, cost := pool.backlog(); n != tc.requests || cost != n*tc.size || len(done) != 0 {
					t.Fatalf("unexpected reservations %d %d", n, cost)
				}
				if !errors.Is(pool.acquireSized(ctx, 1, true), errPolicyPending) || !errors.Is(pool.acquire(ctx), errPolicyPending) {
					t.Fatal("policy or catalog exceeded admission limits")
				}
				if pool.refused.Load() != 2 {
					t.Fatal("unaccounted overload")
				}
				cancel()
				for range tc.requests {
					if !errors.Is(<-done, errPolicyPending) {
						t.Fatal("canceled signer admitted")
					}
				}
				if n, cost := pool.backlog(); n != 0 || cost != 0 || pool.refused.Load() != uint64(tc.requests+2) {
					t.Fatal("reservation leak")
				}
			})
		})
	}
}

func TestSigningPoolDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := newSigningPool(1, 30, policySigners.maxWait)
		if err := pool.acquire(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer pool.release()
		for _, tc := range []struct {
			initial            bool
			deadline, expected time.Duration
		}{{true, 20 * time.Second, 14 * time.Second}, {false, 8 * time.Second, 5 * time.Second}, {true, 200 * time.Millisecond, 200 * time.Millisecond}} {
			ctx, cancel := context.WithTimeout(t.Context(), tc.deadline)
			start := time.Now()
			err := pool.acquireSized(ctx, 1, tc.initial)
			cancel()
			if !errors.Is(err, errPolicyPending) || time.Since(start) != tc.expected {
				t.Fatal("queue exceeded request budget", time.Since(start))
			}
			if n, cost := pool.backlog(); n != 0 || cost != 0 {
				t.Fatal("expired reservation retained")
			}
		}
	})
}

func TestSigningPoolLateInitialAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := newSigningPool(1, 1, policySigners.maxWait)
		if err := pool.acquire(t.Context()); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- pool.acquireSized(t.Context(), 4096, true) }()
		synctest.Wait()
		time.Sleep(12 * time.Second)
		synctest.Wait()
		if n, cost := pool.backlog(); n != 1 || cost != 4096 || len(done) != 0 {
			t.Fatal("initial request lost its reservation before admission")
		}
		pool.release()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		pool.release()
		if n, cost := pool.backlog(); n != 0 || cost != 0 || pool.refused.Load() != 0 {
			t.Fatal("admitted request leaked capacity or counted as a refusal")
		}
	})
}

// Mix policies and a catalog so the byte limit binds before the request
// count. Canceling the catalog must make exactly its reservation reusable.
func TestSigningPoolMixedBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := newSigningPool(cap(policySigners.workers), policySigners.maxWaiting, policySigners.maxWait)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		for range cap(pool.workers) {
			if err := pool.acquire(ctx); err != nil {
				t.Fatal(err)
			}
			defer pool.release()
		}
		done := make(chan error, 62)
		for range 60 {
			go func() { done <- pool.acquireSized(ctx, 32<<10, true) }()
		}
		catalog, stop := context.WithCancel(ctx)
		defer stop()
		result := make(chan error, 1)
		go func() { result <- pool.acquire(catalog) }()
		synctest.Wait()
		if n, cost := pool.backlog(); n != 61 || cost != 2304<<10 {
			t.Fatalf("mixed reservations: %d waiters, %d bytes", n, cost)
		}
		if !errors.Is(pool.acquireSized(ctx, 1, true), errPolicyPending) {
			t.Fatal("one byte over budget was admitted")
		}
		stop()
		if !errors.Is(<-result, errPolicyPending) {
			t.Fatal("canceled catalog was admitted")
		}
		for range 2 {
			go func() { done <- pool.acquireSized(ctx, 192<<10, true) }()
		}
		synctest.Wait()
		if n, cost := pool.backlog(); n != 62 || cost != 2304<<10 || len(done) != 0 {
			t.Fatalf("reservation not reusable: %d waiters, %d bytes", n, cost)
		}
		cancel()
		for range 62 {
			if !errors.Is(<-done, errPolicyPending) {
				t.Fatal("canceled policy was admitted")
			}
		}
		if n, cost := pool.backlog(); n != 0 || cost != 0 || pool.queued.Load() != 63 || pool.refused.Load() != 64 {
			t.Fatal("mixed reservation or accounting leak")
		}
	})
}

// Keep a measurable admission boundary on both small and larger hosts.
// Test counts and bytes independently from the worker implementation.
func TestSigningPoolHostBurst(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		cpus, workers, limit int
	}{
		{"single", 1, 2, 64}, {"small", 4, 2, 64}, {"below", 5, 2, 64},
		{"threshold", 6, 3, 80}, {"many", 256, 3, 80},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pool := signingPoolForHost(tc.cpus)
				if cap(pool.workers) != tc.workers || pool.maxWait != 14*time.Second {
					t.Fatal("unexpected CPU or time budget")
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				for range tc.workers {
					if err := pool.acquire(ctx); err != nil {
						t.Fatal(err)
					}
					defer pool.release()
				}
				remaining := tc.limit - tc.workers
				done := make(chan error, remaining)
				for range remaining {
					go func() { done <- pool.acquireSized(ctx, 4<<10, true) }()
				}
				synctest.Wait()
				if n, b := pool.backlog(); n != remaining || b != remaining*(4<<10) || len(done) != 0 {
					t.Fatalf("first-contact backlog: %d waiters and %d bytes, need %d waiters", n, b, remaining)
				}
				if !errors.Is(pool.acquireSized(ctx, 1, true), errPolicyPending) {
					t.Fatal("one request over budget admitted")
				}
				cancel()
				for range remaining {
					if !errors.Is(<-done, errPolicyPending) {
						t.Fatal("canceled request admitted")
					}
				}
				if n, b := pool.backlog(); n != 0 || b != 0 || pool.refused.Load() != uint64(remaining+1) {
					t.Fatal("leaked admission capacity")
				}
			})
		})
	}
}
