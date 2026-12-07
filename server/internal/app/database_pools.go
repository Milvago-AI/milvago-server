package app

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	controlConnections           int32 = 8
	maxAPIControlConnections     int32 = 16
	maxAPIExtraIngestConnections int32 = 4
	controlAdmissionSplitAt      int32 = 14
	readConnections              int32 = 4
	ingestConnections            int32 = 16
	operationalConnections       int32 = 4
)

// OpenServingPools runs once at startup, before exposing the HTTP listener.
// Identity, policy and readiness retain the original control pool even when
// console reads or event transactions fill their independent connection budgets.
func (a *App) OpenServingPools(ctx context.Context) error {
	if !a.config.ServesAPI() {
		return nil
	}
	if !a.config.validAPIExtraIngestConnections() {
		return errors.New("invalid additional API ingestion connection budget")
	}
	if a.readDB != nil || a.ingestDB != nil {
		return errors.New("serving database pools are already initialized")
	}
	if a.db == nil {
		return errors.New("control database pool is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var admissionReady bool
	if err := a.db.QueryRow(ctx, `SELECT public.device_rate_ready($1)`, runtimeSchemaVersion).Scan(&admissionReady); err != nil || !admissionReady {
		return errors.New("device admission storage is not ready")
	}
	open := func(name string, size int32) (*pgxpool.Pool, error) {
		cfg := a.db.Config().Copy()
		cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = size, 0, 0
		cfg.MaxConnLifetimeJitter = min(cfg.MaxConnLifetime/10, 5*time.Minute)
		cfg.ConnConfig.RuntimeParams["application_name"] = name
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			return nil, err
		}
		if err = pool.Ping(ctx); err != nil {
			pool.Close()
			return nil, err
		}
		return pool, nil
	}
	read, err := open("milvago-console", readConnections)
	if err != nil {
		return err
	}
	// A larger control pool borrows connections from the existing API budget.
	extraControl := max(0, a.config.APIControlConnections-controlConnections)
	ingest, err := open("milvago-ingest", ingestConnections-extraControl+a.config.APIExtraIngestConnections)
	if err != nil {
		read.Close()
		return err
	}
	if err := a.primeDeviceRouting(ctx); err != nil {
		read.Close()
		ingest.Close()
		return err
	}
	a.readDB, a.ingestDB = read, ingest
	// Bounded quota workers leave control capacity available and
	// never borrow the connections budgeted for business and health work.
	a.deviceRates = newDeviceRateDatabaseBatcher(a.db)
	a.heartbeatGroups = newHeartbeatGroup(a)
	// Startup has not served requests yet. Include every pool in the existing
	// aggregate metrics instead of silently reporting only control connections.
	a.metrics = newAppMetrics(a.db, read, ingest)
	a.registerExportMetrics(a.metrics.registry)
	if a.config.APIControlConnections >= controlAdmissionSplitAt {
		// The original two extra connections fit within the ten business
		// permits. Further connections add the same number of business permits.
		business := 10 + max(0, int(a.config.APIExtraIngestConnections)-2)
		a.ingestAdmission.initializeSplit(business, 6)
	} else {
		a.ingestAdmission.initialize(int(ingestConnections))
	}
	a.registerIngestAdmissionMetrics()
	a.registerDeviceRateMetrics()
	a.registerDeviceBatchMetrics(a.heartbeatGroups.dispatch, "milvago_heartbeat_group")
	return nil
}

// CloseServingPools follows HTTP/worker draining. The caller owns the original
// control pool, which may also be used for migration/bootstrap before App exists.
func (a *App) CloseServingPools() {
	if a.heartbeatGroups != nil {
		a.heartbeatGroups.dispatch.close()
	}
	if a.deviceRates != nil {
		a.deviceRates.close()
	}
	if a.readDB != nil {
		a.readDB.Close()
	}
	if a.ingestDB != nil {
		a.ingestDB.Close()
	}
}

func (a *App) consoleDatabase() *pgxpool.Pool {
	if a.readDB != nil {
		return a.readDB
	}
	return a.db
}

func (a *App) requestDatabase(r *http.Request) *pgxpool.Pool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || readOnlyPost(r) {
		return a.consoleDatabase()
	}
	return a.db
}

func (a *App) eventDatabase() *pgxpool.Pool {
	if a.ingestDB != nil {
		return a.ingestDB
	}
	return a.db
}
