package app

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestDeviceRateGroupedAdmissionRetainsControlAndIngestionCapacity(t *testing.T) {
	f := newOutageFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := f.f.a.OpenServingPools(ctx); err != nil {
		t.Fatal(err)
	}
	defer f.f.a.CloseServingPools()
	var held []*pgxpool.Conn
	defer func() {
		for _, connection := range held {
			connection.Release()
		}
	}()
	for range ingestConnections {
		connection, err := f.f.a.ingestDB.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, connection)
	}
	quota, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	if err := f.f.a.checkDeviceRate(quota, f.f.org, f.device, hash(f.credential), "/v2/heartbeat"); err != nil {
		t.Fatal("full ingestion pool prevented bounded durable admission", err)
	}
	locker, err := f.f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Rollback(context.Background())
	var present int
	if err = locker.QueryRow(ctx, `SELECT 1 FROM public.device_rate_counters WHERE organization_id=$1 AND device_id=$2 AND route='/v2/heartbeat' FOR UPDATE`, f.f.org, f.device).Scan(&present); err != nil {
		t.Fatal(err)
	}
	outcomes := make(chan error, 2)
	for n := int64(1); n <= 2; n++ {
		go func() { outcomes <- f.f.a.checkDeviceRate(ctx, f.f.org, f.device, hash(f.credential), "/v2/heartbeat") }()
		deadline := time.Now().Add(time.Second)
		for f.f.a.deviceRates.active.Load() != n {
			if time.Now().After(deadline) {
				t.Fatal("quota fixture could not occupy both bounded workers")
			}
			time.Sleep(time.Millisecond)
		}
	}
	// Both quota workers wait on a real counter lock. Default control capacity
	// must still serve readiness, while no ingestion connection is available.
	response := httptest.NewRecorder()
	f.f.a.ready(response, httptest.NewRequest("GET", "/health/ready", nil))
	if response.Code != 200 {
		t.Fatal("blocked quota groups borrowed every control connection", response.Code)
	}
	requireFixturePoolAcquiredConns(t, f.f.a.db, 2)
	if f.f.a.ingestDB.Stat().AcquiredConns() != ingestConnections {
		t.Fatal("grouped quota changed either connection budget")
	}
	if err = locker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case err := <-outcomes:
			if err != nil {
				t.Fatal("released counter did not recover admissions", err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}
