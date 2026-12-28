package app

import (
	"context"
	"io"
	"log/slog"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestReadmodelWorkerConfigurationLoadsOnlyProjectionCredentials(t *testing.T) {
	t.Setenv("MILVAGO_ROLE", RoleProjector)
	t.Setenv("EDITION", Edition)
	t.Setenv("PROJECTOR_DATABASE_URL", "postgres://synthetic-projector:synthetic-only@127.0.0.1/synthetic")
	t.Setenv("DB_PROJECTOR_ROLE", "milvago_projector")
	t.Setenv("MILVAGO_PROJECTOR_CONNECTIONS", "2")
	t.Setenv("SESSION_KEY", "deliberately-invalid-unused-key")
	t.Setenv("CONTENT_KEY", "deliberately-invalid-unused-key")
	t.Setenv("MIGRATION_DATABASE_URL", "synthetic-unused-migration-url")
	t.Setenv("DATABASE_URL", "synthetic-unused-runtime-url")
	t.Setenv("OIDC_CLIENT_SECRET", "synthetic-unused-identity-secret")
	c, err := LoadConfig()
	if err != nil || c.ProcessRole() != RoleProjector || c.DatabaseURL != "postgres://synthetic-projector:synthetic-only@127.0.0.1/synthetic" || c.ProjectorConnections != 2 || c.ServesAPI() || c.RunsMigrations() {
		t.Fatal("projection configuration requires unrelated serving settings", err)
	}
	if c.SessionCipher != nil || len(c.ContentKeys) != 0 || c.MigrationURL != "" || c.ClientSecret != "" || c.Listen != "" || c.Issuer != "" {
		t.Fatal("projection configuration retained unrelated credentials or listeners")
	}
	for _, invalid := range []string{"0", "1", "5", "-1", "NaN", "2147483648"} {
		t.Setenv("MILVAGO_PROJECTOR_CONNECTIONS", invalid)
		if _, err := LoadConfig(); err == nil {
			t.Fatal("projection configuration accepted an invalid pool size", invalid)
		}
	}
	t.Setenv("MILVAGO_PROJECTOR_CONNECTIONS", "2")
	t.Setenv("PROJECTOR_DATABASE_URL", "")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("projection configuration fell back to another process's credential")
	}
}

func TestReadmodelWorkerProcessPublishesBackfillsAndStops(t *testing.T) {
	keepPresenceCache(t)
	p, pool := newRestrictedProjectorFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=30 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedPresenceReadmodel(t, p, at, 1, "synthetic-worker.example.invalid", "observed", "presence")
	// pgx preserves the original connection string when Config.User changes;
	// serialize this synthetic principal explicitly for the new process pool.
	connection, err := url.Parse(pool.Config().ConnConfig.ConnString())
	if err != nil {
		t.Fatal(err)
	}
	connection.User = url.UserPassword("milvago_projector", "fixture-projector")
	c := Config{Role: RoleProjector, DatabaseURL: connection.String(), ProjectorRole: "milvago_projector", ProjectorConnections: 4}
	done := make(chan error, 1)
	go func() { done <- RunReadmodelProjector(ctx, c, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	for {
		var visits, days, cached int
		err := p.admin.QueryRow(ctx, `SELECT (SELECT coalesce(sum(visits),0)::int FROM readmodel_presence_hours WHERE organization_id=$1),
 (SELECT count(*) FROM readmodel_backfills WHERE organization_id=$1 AND completed),
 (SELECT coalesce(sum((p->>'visits')::int),0)::int FROM readmodel_presence_snapshots h CROSS JOIN LATERAL jsonb_array_elements(h.payload) p
 WHERE h.organization_id=$1 AND h.valid_until>clock_timestamp() AND p->>'provider'='synthetic-worker.example.invalid')`, p.org).Scan(&visits, &days, &cached)
		if err != nil {
			t.Fatal(err)
		}
		if visits == 1 && days >= 2 && cached == 1 {
			break
		}
		select {
		case err := <-done:
			t.Fatal("projection process stopped before durable publication and advancing coverage", err)
		case <-ctx.Done():
			t.Fatalf("projection process did not advance: visits=%d completed_days=%d cached_visits=%d", visits, days, cached)
		case <-time.After(20 * time.Millisecond):
		}
	}
	var connections int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE usename='milvago_projector'
 AND application_name IN ('milvago-projections','milvago-projection-cache')`).Scan(&connections); err != nil || connections == 0 || connections > 4 {
		t.Fatal("projection process exceeded its four-connection budget", connections, err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal("projection process failed graceful cancellation", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("projection process did not join its workers before pool shutdown")
	}
}

func TestReadmodelWorkerProcessRefusesMigrationCredential(t *testing.T) {
	p, _ := newRestrictedProjectorFixture(t)
	c := Config{Role: RoleProjector, DatabaseURL: p.admin.Config().ConnConfig.ConnString(), ProjectorRole: "milvago_projector", ProjectorConnections: 2}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := RunReadmodelProjector(ctx, c, nil); err == nil {
		t.Fatal("projection process accepted the source owner's migration credential")
	}
}

func TestReadmodelWorkerProcessRefreshesCurrentCacheWhileRefreshIsBlocked(t *testing.T) {
	p, pool, at := newPresenceSnapshotFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
	defer cancel()
	if _, err := p.admin.Exec(ctx, `INSERT INTO devices(id,organization_id,credential_hash,hostname,platform,version,status)
 SELECT ('da600000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$1,sha256($2::bytea||convert_to(n::text,'UTF8')),
 'Synthetic cache scheduling','test','0.7.0','approved' FROM generate_series(1,1000) input(n)`, p.org, hash(randomToken())); err != nil {
		t.Fatal(err)
	}
	// The source remains unchanged. Force repair of one existing model header,
	// then hold an uncommitted producer marker for the same refresh key.
	if _, err := p.admin.Exec(ctx, `UPDATE readmodel_presence_buckets SET valid_until='-infinity'
 WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	publishFixtureSnapshot(t, p)
	holder, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(context.Background())
	hold, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(hold)
	if _, err = hold.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err = hold.Exec(ctx, `INSERT INTO readmodel_work(organization_id,device_id,device_scoped,family,bucket_start)
 VALUES($1,$2,true,'shadow',$3)`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	connection, err := url.Parse(pool.Config().ConnConfig.ConnString())
	if err != nil {
		t.Fatal(err)
	}
	connection.User = url.UserPassword("milvago_projector", "fixture-projector")
	c := Config{Role: RoleProjector, DatabaseURL: connection.String(), ProjectorRole: "milvago_projector", ProjectorConnections: 2}
	done := make(chan error, 1)
	go func() { done <- RunReadmodelProjector(ctx, c, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(6 * time.Second):
			t.Error("blocked coverage prevented projection worker shutdown")
		}
	}()
	for {
		var blocked bool
		if err = p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid
 WHERE a.application_name='milvago-projections' AND l.locktype='transactionid' AND NOT l.granted)`).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("fixture never blocked the refresh coordinator", ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	// Keep the repair blocked past the unchanged four-second cache lifetime.
	select {
	case <-time.After(4500 * time.Millisecond):
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var ready bool
	if err = tx.QueryRow(ctx, `SELECT public.current_presence_ready($1,90,false)`, p.org).Scan(&ready); err != nil || !ready {
		t.Fatal("blocked model repair starved the current cache", ready, err)
	}
	var connections int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE usename='milvago_projector'
 AND application_name IN ('milvago-projections','milvago-projection-cache')`).Scan(&connections); err != nil || connections > 2 {
		t.Fatal("independent cache preparation exceeded the total two-connection budget", connections, err)
	}
}

func TestReadmodelWorkerProcessWaitsForCommittedMigration(t *testing.T) {
	p, pool := newRestrictedProjectorFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if _, err := p.admin.Exec(ctx, `CREATE TABLE milvago_storage.synthetic_projection_readiness(calls integer NOT NULL);
 INSERT INTO milvago_storage.synthetic_projection_readiness VALUES(0);
 CREATE OR REPLACE FUNCTION public.readmodel_projector_ready(expected bigint) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 BEGIN UPDATE milvago_storage.synthetic_projection_readiness SET calls=calls+1; RETURN false; END $f$`); err != nil {
		t.Fatal(err)
	}
	connection, err := url.Parse(pool.Config().ConnConfig.ConnString())
	if err != nil {
		t.Fatal(err)
	}
	connection.User = url.UserPassword("milvago_projector", "fixture-projector")
	c := Config{Role: RoleProjector, DatabaseURL: connection.String(), ProjectorRole: "milvago_projector", ProjectorConnections: 2}
	done := make(chan error, 1)
	go func() { done <- RunReadmodelProjector(ctx, c, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	for {
		var checks, coverage int
		if err := p.admin.QueryRow(ctx, `SELECT calls,(SELECT count(*) FROM readmodel_backfills) FROM milvago_storage.synthetic_projection_readiness`).Scan(&checks, &coverage); err != nil {
			t.Fatal(err)
		}
		if coverage != 0 {
			t.Fatal("projector started backfill before committed readiness")
		}
		if checks >= 1 {
			break
		}
		select {
		case err := <-done:
			t.Fatal("projector exited instead of waiting for migration", err)
		case <-ctx.Done():
			t.Fatal("projector did not check migration readiness")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if _, err := p.admin.Exec(ctx, `CREATE OR REPLACE FUNCTION public.readmodel_projector_ready(expected bigint) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$ SELECT true $f$`); err != nil {
		t.Fatal(err)
	}
	for {
		var coverage int
		if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_backfills`).Scan(&coverage); err != nil {
			t.Fatal(err)
		}
		if coverage > 0 {
			break
		}
		select {
		case err := <-done:
			t.Fatal("projector did not resume after committed readiness", err)
		case <-ctx.Done():
			t.Fatal("projector never resumed after migration")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("projector did not stop after readiness recovery")
	}
}
