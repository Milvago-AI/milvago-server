package app

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestIngestHTTPRequestWaitsForBriefBurstWithoutRaisingPayloadConcurrency(t *testing.T) {
	for _, technical := range []bool{false, true} {
		func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			var admission ingestAdmission
			var held []func()
			defer func() {
				for _, release := range held {
					release()
				}
			}()
			for range ingestHTTPPerClass {
				release, err := admission.enterRequest(ctx, technical, 16)
				if err != nil {
					t.Fatal("payload processing capacity was lost", err)
				}
				held = append(held, release)
			}
			opposite, err := admission.enterRequest(ctx, !technical, 16)
			if err != nil {
				t.Fatal("one class consumed the opposite payload budget", err)
			}
			opposite()
			released := make(chan struct{})
			go func() {
				defer close(released)
				timer := time.NewTimer(20 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
				}
				held[0]()
			}()
			defer func() { <-released }()
			release, err := admission.enterRequest(ctx, technical, 16)
			if err != nil {
				t.Fatal("a brief payload burst was rejected instead of waiting for its existing permit", err)
			}
			release()
			release()
		}()
	}
}

func TestIngestHTTPRequestWaitBoundsAndCancellation(t *testing.T) {
	for _, technical := range []bool{false, true} {
		func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var admission ingestAdmission
			var held []func()
			defer func() {
				for _, release := range held {
					release()
				}
			}()
			for range ingestHTTPPerClass {
				release, err := admission.enterRequest(ctx, technical, 16)
				if err != nil {
					t.Fatal(err)
				}
				held = append(held, release)
			}
			waiting, stop := context.WithCancel(ctx)
			var workers sync.WaitGroup
			defer func() { stop(); workers.Wait() }()
			results := make(chan error, ingestHTTPWaitersPerClass)
			for range ingestHTTPWaitersPerClass {
				workers.Go(func() {
					release, err := admission.enterRequest(waiting, technical, 16)
					if release != nil {
						release()
					}
					results <- err
				})
			}
			ticker := time.NewTicker(time.Millisecond)
			defer ticker.Stop()
			for admission.httpSnapshot(technical).Waiting != ingestHTTPWaitersPerClass {
				select {
				case <-ticker.C:
				case <-ctx.Done():
					t.Fatal("HTTP queue did not reach its finite bound")
				}
			}
			overflow, endOverflow := context.WithTimeout(ctx, 100*time.Millisecond)
			release, err := admission.enterRequest(overflow, technical, 16)
			endOverflow()
			if release != nil {
				release()
			}
			if err == nil || errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("full HTTP queue was unbounded or admitted overflow", err)
			}
			stop()
			workers.Wait()
			close(results)
			for err := range results {
				if !errors.Is(err, context.Canceled) {
					t.Fatal("queued HTTP request ignored cancellation", err)
				}
			}
			stats := admission.httpSnapshot(technical)
			if stats.Active != ingestHTTPPerClass || stats.Waiting != 0 || stats.Limit != ingestHTTPPerClass || stats.WaitingLimit != ingestHTTPWaitersPerClass || stats.Waited != ingestHTTPWaitersPerClass || stats.Rejected != 1 || stats.TimedOut != 0 {
				t.Fatal("HTTP queue accounting leaked a permit or changed payload concurrency", stats)
			}
			cancelled, stopCancelled := context.WithCancel(ctx)
			stopCancelled()
			if release, err := admission.enterRequest(cancelled, technical, 16); release != nil || !errors.Is(err, context.Canceled) {
				t.Fatal("cancelled request acquired payload capacity", err)
			}
			held[0]()
			recovered, err := admission.enterRequest(ctx, technical, 16)
			if err != nil {
				t.Fatal("cancelled queue did not recover its permit", err)
			}
			recovered()
			recovered()
			if stats := admission.httpSnapshot(technical); stats.Active != ingestHTTPPerClass-1 || stats.Waiting != 0 {
				t.Fatal("double release stole a later payload permit", stats)
			}
		}()
	}
	t.Run("own-wait-deadline", func(t *testing.T) {
		var admission ingestAdmission
		var held []func()
		defer func() {
			for _, release := range held {
				release()
			}
		}()
		for range ingestHTTPPerClass {
			release, err := admission.enterRequest(context.Background(), true, 16)
			if err != nil {
				t.Fatal(err)
			}
			held = append(held, release)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		release, err := admission.enterRequest(ctx, true, 16)
		if release != nil {
			release()
		}
		if err == nil || ctx.Err() != nil {
			t.Fatal("HTTP gate lost its own finite wait deadline", err)
		}
		stats := admission.httpSnapshot(true)
		if stats.Active != ingestHTTPPerClass || stats.Waiting != 0 || stats.TimedOut != 1 || stats.Waited != 1 {
			t.Fatal("timed-out HTTP wait leaked capacity or accounting", stats)
		}
	})
}
