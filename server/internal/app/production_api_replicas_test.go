package app

import (
	"context"
	"net/http"
	"os"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Two independent application/pool sets share the fixture database and its
// exact quotas. This is intentionally one bounded Go process, not an HA test.
func productionReplicatedAPIHandler(t *testing.T, ctx context.Context, f *observabilityFixture) http.Handler {
	t.Helper()
	configured := os.Getenv("MILVAGO_PRODUCTION_API_REPLICAS")
	if configured == "" || configured == "1" {
		return f.a.Handler()
	}
	if configured != "2" {
		t.Fatal("bounded replica diagnostic accepts only one or two API instances")
	}
	pool, err := pgxpool.NewWithConfig(ctx, f.a.db.Config().Copy())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	configuration := f.a.config
	configuration.Role = RoleAPI
	replica, err := New(ctx, configuration, pool, f.a.log)
	if err != nil {
		t.Fatal("second API initialization failed", err)
	}
	if err = replica.OpenServingPools(ctx); err != nil {
		t.Fatal("second API serving pools did not initialize", err)
	}
	t.Cleanup(replica.CloseServingPools)
	if replica.db == f.a.db || replica.readDB == f.a.readDB || replica.ingestDB == f.a.ingestDB || replica.deviceRates == f.a.deviceRates {
		t.Fatal("replica diagnostic reused an application-owned pool or worker")
	}
	budget := f.a.db.Config().MaxConns + replica.db.Config().MaxConns + 2*(readConnections+ingestConnections)
	if budget > 56 {
		t.Fatal("two API instances exceeded their planned connection ceiling", budget)
	}
	t.Logf("mixed_api_replicas logical_apps=2 independent_pools=true shared_process=true max_connections=%d; no process isolation, proxy or failover qualification", budget)
	t.Cleanup(func() {
		for i, app := range []*App{f.a, replica} {
			t.Logf("mixed_api_replica_admission replica=%d sql_groups=%d individual_checks=%d failed_groups=%d queue_overload=%d",
				i+1, app.deviceRates.batches.Load(), app.deviceRates.requests.Load(), app.deviceRates.failures.Load(), app.deviceRates.overload.Load())
		}
	})
	handlers := []http.Handler{f.a.Handler(), replica.Handler()}
	var next atomic.Uint64
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlers[(next.Add(1)-1)%2].ServeHTTP(w, r)
	})
}
