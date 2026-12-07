package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type rejectedIngestBody struct{ reads int }

func (b *rejectedIngestBody) Read([]byte) (int, error) { b.reads++; return 0, io.EOF }
func (*rejectedIngestBody) Close() error               { return nil }

func TestIngestAdmissionRejectsBeforeReadingPayload(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	if err := f.a.OpenServingPools(ctx); err != nil {
		t.Fatal(err)
	}
	defer f.a.CloseServingPools()
	credential := randomToken()
	if _, err := f.admin.Exec(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'synthetic-payload-limit','windows','0.7.0','approved')`, f.org, hash(credential)); err != nil {
		t.Fatal(err)
	}
	var releases []func()
	defer func() {
		for _, release := range releases {
			release()
		}
	}()
	for range ingestHTTPPerClass {
		release, err := f.a.ingestAdmission.enterRequest(ctx, true, int(ingestConnections))
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	business, err := f.a.ingestAdmission.enterRequest(ctx, false, int(ingestConnections))
	if err != nil {
		t.Fatal("technical payloads consumed the business request budget", err)
	}
	defer business()
	body := &rejectedIngestBody{}
	r := httptest.NewRequest("POST", "/v2/heartbeat", nil)
	r.Body, r.ContentLength = body, 128<<10
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+credential)
	w := httptest.NewRecorder()
	f.a.Handler().ServeHTTP(w, r)
	requireHTTP(t, w, 503)
	if body.reads != 0 || w.Header().Get("Retry-After") != "2" {
		t.Fatal("full HTTP admission decoded a payload or omitted its retry delay", body.reads)
	}
	ready := httptest.NewRecorder()
	f.a.ready(ready, httptest.NewRequest("GET", "/health/ready", nil))
	requireHTTP(t, ready, 200)
}

func TestIngestAdmissionClassesRetainCapacityInsideGlobalPool(t *testing.T) {
	for _, technical := range []bool{false, true} {
		t.Run(fmt.Sprintf("saturated-technical-%t", technical), func(t *testing.T) {
			f := newOutageFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			a := f.f.a
			if err := a.OpenServingPools(ctx); err != nil {
				t.Fatal(err)
			}
			defer a.CloseServingPools()
			_, _, limit := a.ingestAdmission.snapshot(technical)
			capacity := int(ingestConnections)
			reserve := max(1, capacity/4)
			if limit > capacity-reserve || limit < reserve {
				t.Fatal("one class can consume the opposite class reserve", limit, capacity)
			}
			var held []pgx.Tx
			defer func() {
				for _, tx := range held {
					_ = tx.Rollback(context.Background())
				}
			}()
			for n := 0; n < capacity; n++ {
				class := technical
				if n >= limit {
					class = !technical
				}
				tx, err := a.workloadTransaction(ctx, f.f.org, fmt.Sprintf("ee300000-0000-4000-8000-%012d", n), class)
				if err != nil {
					t.Fatal("one saturated class prevented the other using its reserve", n, err)
				}
				held = append(held, tx)
			}
			for _, class := range []bool{technical, !technical} {
				blocked, stop := context.WithTimeout(ctx, 25*time.Millisecond)
				tx, err := a.workloadTransaction(blocked, f.f.org, "ee300000-0000-4000-8000-000000009999", class)
				stop()
				if tx != nil {
					_ = tx.Rollback(ctx)
				}
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("full global budget accepted more work or ignored cancellation", err)
				}
			}
			if a.ingestDB.Stat().AcquiredConns() != ingestConnections || len(a.eventSlots) != capacity || a.db.Stat().AcquiredConns() != 0 {
				t.Fatal("class overlap changed the physical connection ceiling or leaked into control")
			}
			response := httptest.NewRecorder()
			a.ready(response, httptest.NewRequest("GET", "/health/ready", nil))
			requireHTTP(t, response, 200)
		})
	}
}

func TestIngestAdmissionKeepsClassesIndependentAndOneDeviceFair(t *testing.T) {
	var admission ingestAdmission
	ctx := context.Background()
	first, err := admission.acquire(ctx, "organization/device-one", false, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer first()
	second, err := admission.acquire(ctx, "organization/device-two", false, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer second()
	blocked, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if release, err := admission.acquire(blocked, "organization/device-three", false, 4); !errors.Is(err, context.DeadlineExceeded) {
		if release != nil {
			release()
		}
		t.Fatal("business ceiling did not cancel", err)
	}
	technical, err := admission.acquire(ctx, "organization/device-four", true, 4)
	if err != nil {
		t.Fatal("business backlog starved technical traffic", err)
	}
	defer technical()
	if release, err := admission.acquire(ctx, "organization/device-one", true, 4); err == nil {
		release()
		t.Fatal("one device occupied both traffic classes")
	}
	// A second rollback must not release a later request's permit.
	first()
	first()
	recovered, err := admission.acquire(ctx, "organization/device-one", false, 4)
	if err != nil {
		t.Fatal("finished device did not recover admission", err)
	}
	recovered()
}

func TestIngestAdmissionBoundsQueueAndRecoversAfterCancellation(t *testing.T) {
	var admission ingestAdmission
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	held, err := admission.acquire(ctx, "held", false, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer held()
	waiting, stop := context.WithCancel(ctx)
	var workers sync.WaitGroup
	results := make(chan error, ingestPendingPerClass-1)
	for n := 0; n < ingestPendingPerClass-1; n++ {
		workers.Add(1)
		go func(n int) {
			defer workers.Done()
			release, err := admission.acquire(waiting, string(rune(n+256)), false, 2)
			if release != nil {
				release()
			}
			results <- err
		}(n)
	}
	for len(admission.businessPending) < ingestPendingPerClass {
		select {
		case <-ctx.Done():
			stop()
			workers.Wait()
			t.Fatal("queue did not reach its documented bound")
		case <-time.After(time.Millisecond):
		}
	}
	if release, err := admission.acquire(ctx, "overflow", false, 2); err == nil {
		release()
		t.Fatal("queue overflow was admitted")
	}
	stop()
	workers.Wait()
	close(results)
	for err := range results {
		if !errors.Is(err, context.Canceled) {
			t.Fatal("waiting device ignored cancellation", err)
		}
	}
	held()
	for _, key := range []string{"held", "overflow"} {
		release, err := admission.acquire(ctx, key, false, 2)
		if err != nil {
			t.Fatal("cancelled queue leaked a device or class permit", err)
		}
		release()
	}
}

func TestIngestAdmissionHTTPRetriesHeartbeatAndRechecksRevocation(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	if err := f.a.OpenServingPools(ctx); err != nil {
		t.Fatal(err)
	}
	defer f.a.CloseServingPools()
	credential := randomToken()
	var device string
	if err := f.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'synthetic-admission','windows','0.7.0','approved') RETURNING id`, f.org, hash(credential)).Scan(&device); err != nil {
		t.Fatal(err)
	}
	held, err := f.a.workloadTransaction(ctx, f.org, device, true)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Rollback(ctx)
	request := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/v2/heartbeat", bytes.NewBufferString(`{}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+credential)
		w := httptest.NewRecorder()
		f.a.Handler().ServeHTTP(w, r)
		return w
	}
	w := request()
	requireHTTP(t, w, 503)
	if w.Header().Get("Retry-After") != "2" {
		t.Fatal("busy device received no bounded retry delay")
	}
	var changed bool
	if err := f.admin.QueryRow(ctx, `SELECT last_seen IS NOT NULL FROM devices WHERE organization_id=$1 AND id=$2`, f.org, device).Scan(&changed); err != nil || changed {
		t.Fatal("rejected heartbeat changed durable presence", changed, err)
	}
	if err = held.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	w = request()
	requireHTTP(t, w, 200)
	if _, err = f.admin.Exec(ctx, `UPDATE devices SET status='revoked' WHERE organization_id=$1 AND id=$2`, f.org, device); err != nil {
		t.Fatal(err)
	}
	w = request()
	requireHTTP(t, w, 401)
	var transactions int
	if err := f.a.db.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename=$1 AND state IN('idle in transaction','idle in transaction (aborted)')`, f.a.config.RuntimeRole).Scan(&transactions); err != nil || transactions != 0 {
		t.Fatal("heartbeat retry/revocation retained an open transaction", transactions, err)
	}
	// pgx runs the recovery fence's AfterRelease callback asynchronously.
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for f.a.db.Stat().AcquiredConns() != 0 || f.a.ingestDB.Stat().AcquiredConns() != 0 {
		select {
		case <-deadline.C:
			t.Fatal("heartbeat retry/revocation leaked a connection after recovery fence release")
		case <-tick.C:
		}
	}
	families, err := f.a.metrics.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	limits := map[string]float64{}
	for _, family := range families {
		if family.GetName() == "milvago_ingest_admission_limit" {
			for _, metric := range family.Metric {
				for _, label := range metric.Label {
					if label.GetName() == "class" {
						limits[label.GetValue()] = metric.GetGauge().GetValue()
					}
				}
			}
		}
	}
	if len(limits) != 2 || limits["business"] != 8 || limits["technical"] != 8 {
		t.Fatal("metrics lost the split ingestion capacity", limits)
	}
}
