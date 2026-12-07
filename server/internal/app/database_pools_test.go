package app

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestServingPoolsKeepControlAvailableUnderSaturation(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := f.a.OpenServingPools(ctx); err != nil {
		t.Fatal(err)
	}
	defer f.a.CloseServingPools()
	if f.a.db.Config().MaxConns+f.a.readDB.Config().MaxConns+f.a.ingestDB.Config().MaxConns > 28 {
		t.Fatal("serving pools exceeded the documented connection ceiling")
	}
	if f.a.db.Config().MaxConns > controlConnections || f.a.readDB.Config().MaxConns != readConnections || f.a.ingestDB.Config().MaxConns != ingestConnections {
		t.Fatal("unexpected connection budget")
	}
	if f.a.readDB.Config().ConnConfig.User != f.a.db.Config().ConnConfig.User || f.a.ingestDB.Config().ConnConfig.User != f.a.db.Config().ConnConfig.User {
		t.Fatal("serving pool changed database principal")
	}
	if err := f.a.OpenServingPools(ctx); err == nil {
		t.Fatal("duplicate startup leaked pools")
	}
	reads := []*pgxpool.Conn{}
	defer func() {
		for _, conn := range reads {
			conn.Release()
		}
	}()
	for range readConnections {
		conn, err := f.a.readDB.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		reads = append(reads, conn)
	}
	events := []pgx.Tx{}
	defer func() {
		for _, tx := range events {
			tx.Rollback(context.Background())
		}
	}()
	for range ingestConnections {
		tx, err := f.a.eventTransaction(ctx, f.org)
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, tx)
	}
	if err := f.a.sharedRate(ctx, 1, "saturated-workload-control", 60); err != nil {
		t.Fatal("admission blocked by workload pools", err)
	}
	response := httptest.NewRecorder()
	f.a.ready(response, httptest.NewRequest("GET", "/health/ready", nil))
	if response.Code != 200 {
		t.Fatal("readiness blocked by workload pools", response.Code)
	}
	blocked, stop := context.WithTimeout(ctx, 30*time.Millisecond)
	defer stop()
	if _, err := f.a.eventTransaction(blocked, f.org); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("saturated ingestion did not cancel", err)
	}
	if len(f.a.eventSlots) != int(ingestConnections) {
		t.Fatal("cancelled ingestion leaked an admission slot")
	}
	blockedRead, stopRead := context.WithTimeout(ctx, 30*time.Millisecond)
	defer stopRead()
	if conn, err := f.a.readDB.Acquire(blockedRead); err == nil {
		conn.Release()
		t.Fatal("read connection ceiling exceeded")
	}
	if f.a.db.Stat().AcquiredConns() != 0 {
		t.Fatal("workload borrowed or leaked control connections")
	}
	metrics, err := f.a.metrics.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, metric := range metrics {
		if metric.GetName() == "milvago_pg_pool_max_connections" {
			found = metric.GetMetric()[0].GetGauge().GetValue() == float64(f.a.db.Config().MaxConns+readConnections+ingestConnections)
		}
	}
	if !found {
		t.Fatal("metrics omitted workload connection budgets")
	}
	if err := events[0].Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	next, err := f.a.eventTransaction(ctx, f.org)
	if err != nil {
		t.Fatal("ingestion did not recover its slot", err)
	}
	if err = next.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestServingPoolsReallocateConnectionsForLargeControlBudget(t *testing.T) {
	f := newObservabilityFixture(t)
	for _, profile := range []struct {
		name                             string
		control, ingest, extra, business int32
	}{
		{"control-14", 14, 10, 0, 10},
		{"control-14-extra-two", 14, 12, 2, 10},
		{"control-15", 15, 9, 0, 10},
		{"control-16", 16, 8, 0, 10},
		{"control-16-extra-two", 16, 10, 2, 10},
		{"control-16-extra-three", 16, 11, 3, 11},
		{"control-16-extra-four", 16, 12, 4, 12},
	} {
		t.Run(profile.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			config := f.a.config
			config.APIControlConnections = profile.control
			config.APIExtraIngestConnections = profile.extra
			control, err := OpenRuntimeDatabase(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			defer control.Close()
			app, err := New(ctx, config, control, f.a.log)
			if err != nil {
				t.Fatal(err)
			}
			defer app.CloseDiscovery()
			if err := app.OpenServingPools(ctx); err != nil {
				t.Fatal(err)
			}
			defer app.CloseServingPools()

			gotControl := app.db.Config().MaxConns
			gotRead := app.readDB.Config().MaxConns
			gotIngest := app.ingestDB.Config().MaxConns
			if gotControl != profile.control || gotRead != 4 || gotIngest != profile.ingest {
				t.Fatalf("unexpected serving pools: control=%d read=%d ingest=%d", gotControl, gotRead, gotIngest)
			}
			if business, technical := cap(app.ingestAdmission.business), cap(app.ingestAdmission.technical); business != int(profile.business) || technical != 6 {
				t.Fatalf("unexpected admission budgets: business=%d technical=%d", business, technical)
			}
		})
	}
}

func TestServingPoolRouting(t *testing.T) {
	control, read, ingest := &pgxpool.Pool{}, &pgxpool.Pool{}, &pgxpool.Pool{}
	a := &App{db: control, readDB: read, ingestDB: ingest}
	for _, tc := range []struct {
		method, path string
		want         *pgxpool.Pool
	}{
		{"GET", "/api/shadow/events", read},
		{"POST", "/api/dlp/compile", read},
		{"PUT", "/api/settings", control},
		{"POST", "/api/members/invitations", control},
	} {
		if a.requestDatabase(httptest.NewRequest(tc.method, tc.path, nil)) != tc.want {
			t.Fatal("incorrect request pool", tc.method, tc.path)
		}
	}
	if a.eventDatabase() != ingest {
		t.Fatal("ingestion did not use dedicated pool")
	}
	a = &App{db: control}
	if a.eventDatabase() != control || a.consoleDatabase() != control {
		t.Fatal("hand-built App lost its caller-owned pool")
	}
}
