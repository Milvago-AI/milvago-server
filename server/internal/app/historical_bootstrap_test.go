package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func historicalBootstrapLimitsFile(t *testing.T, wire []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "synthetic-history-limits")
	if err := os.WriteFile(path, wire, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HISTORICAL_LIMITS_FILE", path)
}

func historicalBootstrapFixtureConfig(p *projectionFixture) Config {
	config := p.a.config
	config.Role = RoleMigrate
	config.HistoricalJobs = true
	config.HistoricalReservation = 1 << 20
	config.historicalLimits = &historicalJobLimits{Jobs: 4, OrganizationJobs: 3, ActorJobs: 2, Bytes: 8 << 20, OrganizationBytes: 6 << 20, ActorBytes: 4 << 20}
	return config
}

func prepareHistoricalBootstrapSources(t *testing.T, p *projectionFixture) {
	t.Helper()
	role := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	if err := resumeFactStorageGroup(context.Background(), p.admin, role, 7); err != nil {
		t.Fatal(err)
	}
	if err := resumeAuditStorage(context.Background(), p.admin, role, 7); err != nil {
		t.Fatal(err)
	}
}

func TestHistoricalBootstrapLimitsRejectAmbiguousUnboundedOrMistypedInput(t *testing.T) {
	valid := []byte(`{"jobs":4,"organization_jobs":3,"actor_jobs":2,"bytes":8388608,"organization_bytes":6291456,"actor_bytes":4194304}`)
	historicalBootstrapLimitsFile(t, valid)
	limits, err := loadHistoricalLimits()
	if err != nil || limits.Jobs != 4 || limits.ActorBytes != 4<<20 {
		t.Fatal("valid explicit limits rejected", err)
	}
	for _, wire := range [][]byte{
		[]byte(`null`), []byte(`"data:image/png"`), []byte(`{}`),
		[]byte(`{"jobs":4,"jobs":5}`), []byte(`{"Jobs":4}`), []byte(`{"jobs":null}`),
		[]byte(`{"jobs":"data:image/png"}`), []byte(`{"jobs":1.5}`), []byte(`{"jobs":999999999999999999999999}`),
		append(append([]byte{}, valid...), valid...),
	} {
		historicalBootstrapLimitsFile(t, wire)
		if _, err := loadHistoricalLimits(); err == nil {
			t.Fatal("invalid limits input accepted", string(wire))
		}
	}
	var input map[string]any
	if err = json.Unmarshal(valid, &input); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]any{"jobs": 4097, "organization_jobs": 5, "actor_jobs": 4, "bytes": int64(68719476737), "actor_bytes": -1} {
		var changed map[string]any
		_ = json.Unmarshal(valid, &changed)
		changed[name] = value
		wire, _ := json.Marshal(changed)
		historicalBootstrapLimitsFile(t, wire)
		if _, err := loadHistoricalLimits(); err == nil {
			t.Fatal("limits hierarchy or hard bound ignored", name)
		}
	}
}

func TestHistoricalBootstrapMigrationConfigurationNeedsLimitsButNoHistoryOrJournalKeys(t *testing.T) {
	clearRuntimeConfig(t)
	t.Setenv("MILVAGO_ROLE", RoleMigrate)
	t.Setenv("APP_URL", "http://localhost:4020")
	t.Setenv("OIDC_ISSUER", "http://localhost:8080/realms/synthetic")
	t.Setenv("MIGRATION_DATABASE_URL", "postgres://migration@localhost/milvago_test")
	t.Setenv("MILVAGO_HISTORICAL_JOBS", "true")
	t.Setenv("HISTORICAL_JOB_RESERVATION_BYTES", "1048576")
	t.Setenv("HISTORICAL_LIMITS_FILE", "")
	t.Setenv("HISTORICAL_ENCRYPTION_KEYS_FILE", "unreadable-unused-key-file")
	t.Setenv("RECOVERY_JOURNAL_ENCRYPTION_KEYS_FILE", "unreadable-unused-journal-file")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("historical migration accepted missing quota policy")
	}
	historicalBootstrapLimitsFile(t, []byte(`{"jobs":4,"organization_jobs":3,"actor_jobs":2,"bytes":8388608,"organization_bytes":6291456,"actor_bytes":4194304}`))
	config, err := LoadConfig()
	if err != nil || !config.HistoricalJobs || config.historicalLimits == nil || config.historicalPurposeReady || config.SessionCipher != nil || len(config.SigningKey) != 0 {
		t.Fatal("migration loaded serving key responsibilities", err)
	}
	t.Setenv("HISTORICAL_JOB_RESERVATION_BYTES", "8388608")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("migration accepted reservation larger than its actor cap")
	}
}

func TestHistoricalBootstrapRequiresTrustedSourcesBeforeCreatingOwnerStorage(t *testing.T) {
	p := newProjectionFixture(t)
	config := historicalBootstrapFixtureConfig(p)
	if tag, err := p.admin.Exec(context.Background(), `UPDATE milvago_storage.temporal_backfills SET complete=false WHERE relation='audit' AND complete`); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("fixture did not mark its prepared audit source incomplete", err)
	}
	if err := initializeHistoricalBootstrap(context.Background(), p.admin, config); err == nil {
		t.Fatal("historical storage accepted unprepared sources")
	}
	var absent bool
	if err := p.admin.QueryRow(context.Background(), `SELECT to_regclass('public.historical_budget') IS NULL AND to_regclass('public.historical_policy_epochs') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("source preflight failure created history storage", absent, err)
	}
	if _, err := p.admin.Exec(context.Background(), `UPDATE milvago_storage.temporal_backfills SET complete=true WHERE relation='audit'`); err != nil {
		t.Fatal(err)
	}
	prepareHistoricalBootstrapSources(t, p)
	if err := initializeHistoricalBootstrap(context.Background(), p.admin, config); err != nil {
		t.Fatal("complete source migration did not permit historical bootstrap", err)
	}
	var denied bool
	if err := p.a.db.QueryRow(context.Background(), `SELECT NOT has_table_privilege(current_user,'public.historical_jobs','SELECT,INSERT,UPDATE,DELETE') AND NOT has_table_privilege(current_user,'public.historical_budget','SELECT,INSERT,UPDATE,DELETE')`).Scan(&denied); err != nil || !denied {
		t.Fatal("bootstrap gave runtime raw history access", denied, err)
	}
}

func TestHistoricalBootstrapResumesCommittedStagesAndKeepsServingClosedUntilAuthority(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	prepareHistoricalBootstrapSources(t, p)
	config := historicalBootstrapFixtureConfig(p)
	if _, err := initializeHistoricalJobs(ctx, p.admin, *config.historicalLimits); err != nil {
		t.Fatal(err)
	}
	configureHistoricalServingFixture(t, p)
	if err := p.a.OpenHistoricalServing(ctx); err == nil || p.a.historicalRegistered {
		t.Fatal("storage-only stage opened serving", err)
	}
	if err := initializeHistoricalJobAPI(ctx, p.admin, config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	if err := p.a.OpenHistoricalServing(ctx); err == nil || p.a.historicalRegistered {
		t.Fatal("entry-only stage opened serving without authority", err)
	}
	if err := initializeHistoricalBootstrap(ctx, p.admin, config); err != nil {
		t.Fatal("committed bootstrap stages did not resume", err)
	}
	if err := p.a.OpenHistoricalServing(ctx); err != nil {
		t.Fatal("complete bootstrap remained closed", err)
	}
	query := historicalQuery{Version: 1, Family: "events", From: historicalUTCDay(time.Now()).Add(-48 * time.Hour), Until: historicalUTCDay(time.Now()).Add(-24 * time.Hour)}
	wire, _ := json.Marshal(query)
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(920), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	if err := initializeHistoricalBootstrap(ctx, p.admin, config); err != nil {
		t.Fatal("completed bootstrap was not idempotent", err)
	}
	var jobs int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2 AND state='queued'`, p.org, id).Scan(&jobs); err != nil || jobs != 1 {
		t.Fatal("bootstrap reset an accepted job", jobs, err)
	}
	changed := *config.historicalLimits
	changed.Jobs++
	config.historicalLimits = &changed
	if err := initializeHistoricalBootstrap(ctx, p.admin, config); err == nil {
		t.Fatal("bootstrap silently replaced existing quotas")
	}
}

func TestHistoricalBootstrapNormalMigrationPathInstallsOptionalModule(t *testing.T) {
	p := newProjectionFixture(t)
	config := historicalBootstrapFixtureConfig(p)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	pool, err := openDatabase(ctx, config, 7)
	if err != nil {
		t.Fatal("normal migration did not install the requested history module", err)
	}
	defer pool.Close()
	configureHistoricalServingFixture(t, p)
	if err = p.a.OpenHistoricalServing(ctx); err != nil {
		t.Fatal("normal migration left the requested serving module incomplete", err)
	}
	var denied bool
	if err = pool.QueryRow(ctx, `SELECT NOT has_table_privilege(current_user,'public.historical_pages','SELECT,INSERT,UPDATE,DELETE')`).Scan(&denied); err != nil || !denied {
		t.Fatal("normal migration exposed private artifact pages", denied, err)
	}
}
