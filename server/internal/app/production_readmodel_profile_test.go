package app

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestProductionReadmodelProfileOptionRejectsAmbiguousActivation(t *testing.T) {
	for _, value := range []string{"yes", "TRUE", "true\n", "image/png", "{}", "[]", "null", "2"} {
		t.Run(value, func(t *testing.T) {
			schemaMigrationEnvironment(t)
			t.Setenv("MILVAGO_PRODUCTION_READMODELS", value)
			if _, err := LoadConfig(); err == nil {
				t.Fatal("schema job silently ignored an invalid production profile")
			}
		})
	}
}

func TestProductionReadmodelProfileFreshSchemaProvidesHistoricalSearchPrerequisites(t *testing.T) {
	p := newProjectionFixture(t)
	schemaMigrationEnvironment(t)
	t.Setenv("DATABASE_URL", p.a.config.DatabaseURL)
	t.Setenv("MIGRATION_DATABASE_URL", p.a.config.MigrationURL)
	t.Setenv("DB_RUNTIME_ROLE", p.a.config.RuntimeRole)
	t.Setenv("DB_PROJECTOR_ROLE", "milvago_projector")
	t.Setenv("MILVAGO_PRODUCTION_READMODELS", "true")
	t.Setenv("MILVAGO_HISTORICAL_JOBS", "true")
	t.Setenv("MILVAGO_HISTORICAL_CONVERSATIONS", "true")
	t.Setenv("MILVAGO_HISTORICAL_INVENTORY", "true")
	t.Setenv("HISTORICAL_JOB_RESERVATION_BYTES", "1048576")
	historicalBootstrapLimitsFile(t, []byte(`{"jobs":4,"organization_jobs":3,"actor_jobs":2,"bytes":8388608,"organization_bytes":6291456,"actor_bytes":4194304}`))
	c, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var initiallyAbsent bool
	if err = p.admin.QueryRow(ctx, `SELECT to_regclass('public.identity_read_floors') IS NULL AND to_regclass('public.readmodel_conversation_global') IS NULL`).Scan(&initiallyAbsent); err != nil || !initiallyAbsent {
		t.Fatal("fresh profile fixture preinstalled its missing prerequisites", initiallyAbsent, err)
	}
	for range 2 {
		pool, err := openDatabase(ctx, c, 31)
		if err != nil {
			t.Fatal("explicit schema profile did not initialize or resume", err)
		}
		pool.Close()
	}
	var ready bool
	if err = p.admin.QueryRow(ctx, `SELECT to_regclass('public.readmodel_conversation_global') IS NOT NULL
 AND to_regprocedure('public.identity_retained_after(uuid)') IS NOT NULL
 AND to_regclass('public.identity_read_floors') IS NOT NULL
 AND to_regclass('public.identity_maintenance_scan') IS NOT NULL
 AND EXISTS(SELECT 1 FROM public.identity_binding_bootstrap WHERE organization_id=$1 AND complete)`, p.org).Scan(&ready); err != nil || !ready {
		t.Fatal("schema profile omitted durable identity or global history prerequisites", ready, err)
	}
	configureHistoricalServingFixture(t, p)
	p.a.config.HistoricalConversations = true
	if err = p.a.OpenHistoricalServing(ctx); err != nil {
		t.Fatal(err)
	}
	day := historicalUTCDay(time.Now()).Add(-48 * time.Hour)
	query := historicalQuery{Version: 1, Family: "conversations", From: day, Until: day.Add(24 * time.Hour)}
	historicalEventWorkerSeed(t, p, query, 1)
	if _, err = p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity)
 VALUES($1,$2,'00000000-0000-0000-0000-000000000000',$3,'prompt','synthetic.invalid','synthetic','browser','observed',1,1,'unknown')`, p.org, p.device, query.From.Add(time.Hour+time.Microsecond)); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.sessions SET mfa=false,mfa_verified_at=NULL WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	query.Filters.Search = "^synthetic$"
	query.Filters.Conversation = &historicalConversationFilters{Regex: []string{"query"}}
	id := historicalSearchPrepare(t, p, query, 32900)
	historicalNameWorkerFinish(t, p, id, 200)
	page := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil)
	requireHTTP(t, page, 200)
	var result struct {
		Items []struct {
			Events int `json:"events"`
		} `json:"items"`
	}
	if json.Unmarshal(page.Body.Bytes(), &result) != nil || len(result.Items) != 2 || result.Items[0].Events != 1 || result.Items[1].Events != 1 {
		t.Fatal("real schema migration did not make global metadata search usable", page.Body.String())
	}
	query.Filters.Search = "^synthetic-no-match$"
	id = historicalSearchPrepare(t, p, query, 32901)
	historicalNameWorkerFinish(t, p, id, 200)
	status := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id, nil, "", nil)
	requireHTTP(t, status, 200)
	var empty struct {
		State string `json:"state"`
		Pages int    `json:"pages"`
	}
	if json.Unmarshal(status.Body.Bytes(), &empty) != nil || empty.State != "complete" || empty.Pages != 0 {
		t.Fatal("global search without matches did not complete as an empty result", status.Body.String())
	}
}

func TestProductionReadmodelProfileOnlySchemaJobMayActivate(t *testing.T) {
	for _, value := range []string{"", "0", "false", "1", "true"} {
		schemaMigrationEnvironment(t)
		t.Setenv("MILVAGO_PRODUCTION_READMODELS", value)
		c, err := LoadConfig()
		if err != nil || c.ProductionReadmodels != (value == "1" || value == "true") {
			t.Fatal("explicit production profile configuration changed", value, err)
		}
		if c.Issuer != "" || c.SessionCipher != nil || len(c.ContentKeys) != 0 || len(c.SigningKey) != 0 {
			t.Fatal("SQL-only production migration acquired producer or identity secrets")
		}
	}
	for _, role := range []string{"", RoleAll, RoleMigrate, RoleAPI, RoleProjector, RoleIdentityMaintenance, RoleHistoricalWorker, RoleRecoveryStateMigrate} {
		t.Setenv("MILVAGO_ROLE", role)
		t.Setenv("MILVAGO_PRODUCTION_READMODELS", "true")
		if _, err := LoadConfig(); !errors.Is(err, errProductionReadmodelMigration) {
			t.Fatal("non-schema process accepted production activation", role, err)
		}
	}
	base := Config{ProductionReadmodels: true, Role: RoleSchemaMigrate, DatabaseURL: "postgres://runtime@localhost/fixture", MigrationURL: "postgres://migration@localhost/fixture", RuntimeRole: "milvago_runtime", ProjectorRole: "milvago_projector"}
	for _, change := range []func(*Config){
		func(c *Config) { c.Role = RoleAll },
		func(c *Config) { c.RuntimeRole = "image/png" },
		func(c *Config) { c.ProjectorRole = c.RuntimeRole },
		func(c *Config) { c.ProjectorRole = "" },
		func(c *Config) { c.DatabaseURL = "" },
		func(c *Config) { c.MigrationURL = "" },
		func(c *Config) { c.recoveryBoot = &recoveryBootProof{} },
	} {
		c := base
		change(&c)
		if _, err := openDatabase(context.Background(), c, 1); !errors.Is(err, errProductionReadmodelMigration) {
			t.Fatal("direct caller bypassed migration configuration admission", err)
		}
	}
}

func TestProductionReadmodelProfileFenceExcludesRuntimeAndRechecksActivation(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cfg, err := pgxpool.ParseConfig(p.a.config.MigrationURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns, cfg.MinConns = 1, 0
	attachProductionReadmodelMigrationFence(cfg)
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal("restricted migration owner could not acquire its exclusive fence", err)
	}
	pid := conn.Conn().PgConn().PID()
	defer conn.Release()
	var exclusive bool
	if err = p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks
 WHERE pid=$1 AND locktype='advisory' AND mode='ExclusiveLock' AND granted
 AND classid=((hashtextextended('milvago/recovery/activation-fence/v1',0)>>32)&4294967295)::oid
 AND objid=(hashtextextended('milvago/recovery/activation-fence/v1',0)&4294967295)::oid AND objsubid=1)`, pid).Scan(&exclusive); err != nil || !exclusive {
		t.Fatal("migration borrow does not hold its exclusive activation fence", exclusive, err)
	}
	blocked, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	runtime, err := p.a.db.Acquire(blocked)
	stop()
	if err == nil {
		runtime.Release()
		t.Fatal("runtime borrow crossed an active schema migration fence")
	}
	conn.Release()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var released bool
		if err = p.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND mode='ExclusiveLock' AND granted)`, pid).Scan(&released); err != nil {
			t.Fatal(err)
		}
		if released {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("migration pool retained an exclusive fence after release")
		}
		time.Sleep(10 * time.Millisecond)
	}
	runtime, err = p.a.db.Acquire(ctx)
	if err != nil {
		t.Fatal("runtime borrow did not resume after the migration frame", err)
	}
	runtime.Release()
	if _, err = p.admin.Exec(ctx, `CREATE TABLE public.recovery_journal_identity(synthetic boolean)`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TABLE public.recovery_journal_identity`); err != nil {
			t.Error(err)
		}
	}()
	if _, err = pool.Exec(ctx, `CREATE TABLE public.synthetic_unadmitted_readmodel_profile(synthetic boolean)`); !errors.Is(err, errRecoveryBootProof) {
		t.Fatal("recycled migration connection did not refuse new recovery authority", err)
	}
	var untouched bool
	if err = p.admin.QueryRow(ctx, `SELECT to_regclass('public.synthetic_unadmitted_readmodel_profile') IS NULL`).Scan(&untouched); err != nil || !untouched {
		t.Fatal("refused migration executed DDL", untouched, err)
	}
}

func TestProductionReadmodelProfileFenceRefusesRuntimePrincipal(t *testing.T) {
	p := newProjectionFixture(t)
	cfg, err := pgxpool.ParseConfig(p.a.config.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns, cfg.MinConns = 1, 0
	attachProductionReadmodelMigrationFence(cfg)
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err = pool.Exec(ctx, `CREATE TABLE public.synthetic_runtime_profile_ddl(synthetic boolean)`); !errors.Is(err, errRecoveryBootProof) {
		t.Fatal("runtime principal was admitted to the schema profile", err)
	}
}

func TestProductionReadmodelProfileFenceIgnoresTemporaryCatalogShadowing(t *testing.T) {
	p := newProjectionFixture(t)
	cfg, err := pgxpool.ParseConfig(p.a.config.MigrationURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns, cfg.MinConns = 1, 0
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `CREATE TEMP TABLE pg_roles(synthetic boolean); CREATE TEMP TABLE pg_class(synthetic boolean)`)
		return err
	}
	attachProductionReadmodelMigrationFence(cfg)
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var value int
	if err = pool.QueryRow(ctx, `SELECT 1`).Scan(&value); err != nil || value != 1 {
		t.Fatal("temporary lookalikes changed the migration principal check", value, err)
	}
}
