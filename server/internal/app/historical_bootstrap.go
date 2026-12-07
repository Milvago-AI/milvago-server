package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func loadHistoricalLimits() (*historicalJobLimits, error) {
	path := os.Getenv("HISTORICAL_LIMITS_FILE")
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 2 || info.Size() > 2048 {
		return nil, errors.New("historical limits file is unavailable")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("historical limits file is unavailable")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, errors.New("historical limits file is unavailable")
	}
	wire, err := io.ReadAll(io.LimitReader(file, 2049))
	if err != nil || len(wire) > 2048 {
		return nil, errors.New("invalid historical limits")
	}
	scanner := json.NewDecoder(bytes.NewReader(wire))
	scanner.UseNumber()
	tokens := 64
	if scanHistoricalJSON(scanner, 0, &tokens) != nil {
		return nil, errors.New("invalid historical limits")
	}
	if _, err = scanner.Token(); err != io.EOF {
		return nil, errors.New("invalid historical limits")
	}
	var input struct {
		Jobs              int   `json:"jobs"`
		OrganizationJobs  int   `json:"organization_jobs"`
		ActorJobs         int   `json:"actor_jobs"`
		Bytes             int64 `json:"bytes"`
		OrganizationBytes int64 `json:"organization_bytes"`
		ActorBytes        int64 `json:"actor_bytes"`
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil {
		return nil, errors.New("invalid historical limits")
	}
	limits := &historicalJobLimits{Jobs: input.Jobs, OrganizationJobs: input.OrganizationJobs, ActorJobs: input.ActorJobs, Bytes: input.Bytes, OrganizationBytes: input.OrganizationBytes, ActorBytes: input.ActorBytes}
	if !limits.valid() {
		return nil, errors.New("invalid historical limits")
	}
	return limits, nil
}

// Run only after the ordinary source migrations/backfills. Each existing
// initializer commits a bounded, resumable stage. API startup stays closed until
// all stages and source contracts validate; no serving role executes this DDL.
// Existing quotas, grants or function definitions are checked, never repaired.
func initializeHistoricalBootstrap(ctx context.Context, pool *pgxpool.Pool, config Config) error {
	if !config.HistoricalJobs {
		return nil
	}
	if err := validateHistoricalBootstrapConfig(config); err != nil {
		return err
	}
	if pool == nil {
		return errors.New("historical migration database is unavailable")
	}
	if config.HistoricalHealth {
		if err := finishProductionReadmodelIndex(ctx, pool, func(ctx context.Context, pool *pgxpool.Pool) (conversationIndexPass, error) {
			return prepareProductionReadmodelSourceIndexBatch(ctx, pool, "health_history")
		}); err != nil {
			return err
		}
	}
	if config.HistoricalDLP || config.HistoricalConversations {
		if err := finishProductionReadmodelIndex(ctx, pool, func(ctx context.Context, pool *pgxpool.Pool) (conversationIndexPass, error) {
			return prepareProductionReadmodelSourceIndexBatch(ctx, pool, "dlp_history")
		}); err != nil {
			return err
		}
	}
	if config.HistoricalInventory {
		if err := finishProductionReadmodelIndex(ctx, pool, func(ctx context.Context, pool *pgxpool.Pool) (conversationIndexPass, error) {
			return prepareProductionReadmodelSourceIndexBatch(ctx, pool, "inventory_web_history")
		}); err != nil {
			return err
		}
	}
	if config.HistoricalConversations {
		for _, profile := range []string{"conversation_context", "conversation_dlp_links"} {
			if err := finishProductionReadmodelIndex(ctx, pool, func(ctx context.Context, pool *pgxpool.Pool) (conversationIndexPass, error) {
				return prepareProductionReadmodelSourceIndexBatch(ctx, pool, profile)
			}); err != nil {
				return err
			}
		}
	}
	preflight, cancel := context.WithTimeout(ctx, 6*time.Second)
	tx, err := pool.Begin(preflight)
	if err != nil {
		cancel()
		return err
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(preflight, tx); err == nil {
		err = historicalJobRuntimePrincipal(preflight, tx, config.RuntimeRole)
	}
	if err == nil {
		err = requireHistoricalAuditSource(preflight, tx, config.RuntimeRole)
	}
	if err == nil {
		err = requireHistoricalEventSource(preflight, tx, config.RuntimeRole)
	}
	if err == nil {
		err = requireHistoricalEventRetention(preflight, tx, config.RuntimeRole)
	}
	if err == nil && config.HistoricalHealth {
		err = requireHistoricalHealthSource(preflight, tx, config.RuntimeRole)
	}
	if err == nil && (config.HistoricalDLP || config.HistoricalConversations) {
		err = requireHistoricalDLPSource(preflight, tx, config.RuntimeRole)
	}
	rollbackReadmodelWork(tx)
	cancel()
	if err != nil {
		return errors.New("historical migration requires complete trusted source storage")
	}
	if _, err = initializeHistoricalJobs(ctx, pool, *config.historicalLimits); err != nil {
		return err
	}
	if err = initializeHistoricalJobAPI(ctx, pool, config.RuntimeRole); err != nil {
		return err
	}
	if err = initializeHistoricalAuthority(ctx, pool); err != nil {
		return err
	}
	if config.HistoricalHealth {
		if err = initializeHistoricalHealthSourceEntry(ctx, pool, config.RuntimeRole); err != nil {
			return err
		}
	}
	if config.HistoricalDLP {
		if err = initializeHistoricalDLPSourceEntry(ctx, pool, config.RuntimeRole); err != nil {
			return err
		}
	}
	if config.HistoricalConversations {
		if err = initializeHistoricalConversations(ctx, pool, config.RuntimeRole); err != nil {
			return err
		}
	}
	if config.HistoricalInventory {
		if err = initializeHistoricalInventoryWebParts(ctx, pool, config.RuntimeRole); err != nil {
			return err
		}
		if err = initializeHistoricalInventoryNativeParts(ctx, pool, config.RuntimeRole); err != nil {
			return err
		}
		if err = initializeHistoricalInventorySourceEntry(ctx, pool, config.RuntimeRole); err != nil {
			return err
		}
	}
	if config.HistoricalDiscovery {
		if err = initializeHistoricalDiscoveryAdmission(ctx, pool, config.RuntimeRole); err != nil {
			return err
		}
		return initializeHistoricalDiscoverySourceEntry(ctx, pool, config.RuntimeRole)
	}
	return nil
}

func validateHistoricalBootstrapConfig(config Config) error {
	if !config.HistoricalJobs {
		return nil
	}
	if !config.RunsMigrations() || config.historicalLimits == nil || !config.historicalLimits.valid() || config.HistoricalReservation < 1<<20 || config.HistoricalReservation > historicalMaximumReservation || config.HistoricalReservation > config.historicalLimits.ActorBytes {
		return errors.New("historical migration limits are unavailable or inconsistent")
	}
	return nil
}
