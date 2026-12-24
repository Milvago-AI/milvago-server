package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"milvago/server/internal/app"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if e := run(ctx, log); e != nil {
		log.Error("Milvago failed", "error", e)
		os.Exit(1)
	}
}

func run(ctx context.Context, log *slog.Logger) (result error) {
	c, e := app.LoadConfig()
	if e != nil {
		return e
	}
	if c.ProcessRole() == app.RoleHistoricalWorker {
		return app.RunHistoricalWorker(ctx, c, log)
	}
	if c.ProcessRole() == app.RoleHistoricalMaintenance {
		return app.RunHistoricalMaintenance(ctx, c, log)
	}
	if c.ProcessRole() == app.RoleRecoveryMembershipBind {
		return app.RunRecoveryMembershipBind(ctx, c, log)
	}
	if c.ProcessRole() == app.RoleRecoveryStateMigrate {
		return app.RunRecoveryStateMigration(ctx, c)
	}
	if c.ProcessRole() == app.RoleRecoveryIntents {
		return app.RunRecoveryIntentSender(ctx, c, log)
	}
	if c.ProcessRole() == app.RoleRecoveryJournal || c.ProcessRole() == app.RoleRecoveryJournalMigrate {
		return app.RunRecoveryJournal(ctx, c, log)
	}
	if c.ProcessRole() == app.RolePartitions {
		return app.RunPartitionMaintenance(ctx, c, log)
	}
	if c.ProcessRole() == app.RoleProjector {
		return app.RunReadmodelProjector(ctx, c, log)
	}
	if c.ProcessRole() == app.RoleIdentityMaintenance {
		return app.RunIdentityMaintenance(ctx, c, log)
	}
	if c.ProcessRole() == app.RoleHealthMaintenance {
		return app.RunHealthMaintenance(ctx, c, log)
	}
	if c.ProcessRole() == app.RoleAll || c.ProcessRole() == app.RoleMigrate {
		lease, err := app.AcquireRecoveryLegacyLease(ctx, c)
		if err != nil {
			return err
		}
		ctx = lease.Context()
		// Registered before pool and App cleanup: exclusion survives all draining.
		defer func() { result = errors.Join(result, lease.Close(), lease.Err()) }()
	}
	startupTimeout := 90 * time.Second
	if c.RunsMigrations() {
		startupTimeout = 30 * time.Minute
	}
	startup, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()
	open := app.OpenRuntimeDatabase
	if c.RunsMigrations() {
		open = app.OpenDatabase
	}
	db, e := open(startup, c)
	if e != nil {
		return e
	}
	defer db.Close()
	if c.ProcessRole() == app.RoleSchemaMigrate {
		log.Info("Milvago schema migration completed", "edition", app.Edition)
		return nil
	}

	if c.ProcessRole() == app.RoleMigrate {
		if e = app.Bootstrap(startup, c, db, log); e == nil {
			log.Info("Milvago migration completed", "edition", app.Edition)
		}
		return e
	}
	a, e := app.New(startup, c, db, log)
	if e != nil {
		return e
	}
	defer a.CloseExportConnections()
	defer a.CloseDiscovery()
	if e = a.OpenServingPools(startup); e != nil {
		return e
	}
	defer a.CloseServingPools()
	if e = a.OpenHistoricalServing(startup); e != nil {
		return e
	}
	defer a.CloseHistoricalServing()
	cancel()
	srv := &http.Server{Addr: c.Listen, Handler: a.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 100 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 * 1024}
	listener, e := net.Listen("tcp", c.Listen)
	if e != nil {
		return e
	}
	workers := []func(context.Context){}
	switch c.ProcessRole() {
	case app.RoleAll:
		workers = append(workers, a.Maintain, a.RunExports)
	case app.RoleMaintenance:
		workers = append(workers, a.Maintain)
	case app.RoleExports:
		workers = append(workers, a.RunExports)
	}
	log.Info("Milvago listening", "address", c.Listen, "edition", app.Edition, "role", c.ProcessRole())
	agents, sockets, err := a.AgentListeners(srv.Handler)
	if err != nil {
		listener.Close()
		return err
	}
	group, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, len(agents))
	for i, agent := range agents {
		go func() {
			defer stop()
			done <- serveAndDrain(group, agent, sockets[i], 110*time.Second)
		}()
	}
	result = serveAndDrain(group, srv, listener, 110*time.Second, workers...)
	stop()
	for range agents {
		result = errors.Join(result, <-done)
	}
	return result
}

// The signal stops new work first. Shutdown is awaited in the main goroutine,
// while request contexts remain alive until their responses finish. Background
// jobs honor cancellation and are joined before the database pool is closed.
func serveAndDrain(ctx context.Context, srv *http.Server, listener net.Listener, grace time.Duration, workers ...func(context.Context)) error {
	background, stop := context.WithCancel(ctx)
	defer stop()
	var tasks sync.WaitGroup
	for _, worker := range workers {
		tasks.Add(1)
		go func(work func(context.Context)) {
			defer tasks.Done()
			work(background)
		}(worker)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(listener) }()
	var serveError error
	select {
	case <-ctx.Done():
	case serveError = <-served:
	}
	stop()
	deadline, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	shutdownError := srv.Shutdown(deadline)
	if shutdownError != nil {
		_ = srv.Close()
	}
	done := make(chan struct{})
	go func() {
		tasks.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-deadline.Done():
		return errors.Join(serveError, shutdownError, errors.New("background shutdown deadline exceeded"))
	}
	if errors.Is(serveError, http.ErrServerClosed) {
		serveError = nil
	}
	return errors.Join(serveError, shutdownError)
}
