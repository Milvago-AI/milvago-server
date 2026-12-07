package identitystorage

import (
	"context"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type fixture struct {
	config         Config
	source, target *pgx.Conn
}

func newFixture(t *testing.T, withSource bool) *fixture {
	t.Helper()
	if os.Getenv("MILVAGO_IDENTITY_FIXTURE") == "" {
		if os.Getenv("MILVAGO_REQUIRE_IDENTITY_INTEGRATION") == "1" {
			t.Fatal("owned identity fixture is required")
		}
		t.Skip("requires two explicitly owned identity fixture clusters")
	}
	ctx := context.Background()
	connect := func(name string) *pgx.Conn {
		raw := os.Getenv(name)
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() != "127.0.0.1" || u.Path != "/postgres" || (u.Port() != "5432" && u.Port() != "5433") {
			t.Fatal("unsafe fixture coordinates")
		}
		conn, err := pgx.Connect(ctx, raw)
		if err != nil {
			t.Fatal("fixture connection unavailable")
		}
		t.Cleanup(func() { conn.Close(context.Background()) })
		var marker string
		if err = conn.QueryRow(ctx, `SELECT current_setting('milvago.identity_fixture',true)`).Scan(&marker); err != nil || marker != os.Getenv("MILVAGO_IDENTITY_FIXTURE") {
			t.Fatal("fixture ownership marker mismatch")
		}
		return conn
	}
	source, target := connect("TEST_IDENTITY_SOURCE_URL"), connect("TEST_IDENTITY_TARGET_URL")
	for _, entry := range []struct {
		db            *pgx.Conn
		create, login bool
	}{{source, withSource, true}, {target, true, false}} {
		if _, err := entry.db.Exec(ctx, `DROP DATABASE IF EXISTS milvago_identity WITH(FORCE)`); err != nil {
			t.Fatal("fixture database reset failed")
		}
		if _, err := entry.db.Exec(ctx, `DROP ROLE IF EXISTS milvago_identity`); err != nil {
			t.Fatal("fixture role reset failed")
		}
		if entry.db == target && os.Getenv("IDENTITY_TEST_INIT_SCRIPT") != "" {
			cfg, err := pgx.ParseConfig(os.Getenv("TEST_IDENTITY_TARGET_URL"))
			if err != nil {
				t.Fatal("invalid initializer fixture")
			}
			command := exec.CommandContext(ctx, "/bin/sh", os.Getenv("IDENTITY_TEST_INIT_SCRIPT"))
			command.Env = []string{"PATH=/usr/lib/postgresql/18/bin:/usr/bin:/bin", "HOME=/scratch/home", "TMPDIR=/scratch/tmp", "PGHOST=127.0.0.1", "PGPORT=5433",
				"POSTGRES_USER=" + cfg.User, "PGPASSWORD=" + cfg.Password, "IDENTITY_DB_PASSWORD=" + strings.Repeat("fixture-only-", 4)}
			if result, err := command.CombinedOutput(); err != nil || len(result) > 8192 {
				t.Fatal("production identity initializer failed")
			}
			continue
		}
		role := `CREATE ROLE milvago_identity NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`
		if entry.login {
			role = `CREATE ROLE milvago_identity LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`
		}
		if _, err := entry.db.Exec(ctx, role); err != nil {
			t.Fatal(err)
		}
		if entry.create {
			if _, err := entry.db.Exec(ctx, `CREATE DATABASE milvago_identity OWNER milvago_identity`); err != nil {
				t.Fatal(err)
			}
			if _, err := entry.db.Exec(ctx, `REVOKE ALL ON DATABASE milvago_identity FROM PUBLIC`); err != nil {
				t.Fatal(err)
			}
		}
	}
	c := Config{SourceURL: os.Getenv("TEST_IDENTITY_SOURCE_URL"), Instance: strings.Repeat("a", 64), ToolsDirectory: os.Getenv("IDENTITY_TEST_TOOLS"), ScratchDirectory: t.TempDir()}
	targetURL, _ := url.Parse(os.Getenv("TEST_IDENTITY_TARGET_URL"))
	targetURL.Path = "/milvago_identity"
	c.TargetURL = targetURL.String()
	if err := source.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&c.SourceSystemID); err != nil {
		t.Fatal(err)
	}
	if err := target.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&c.TargetSystemID); err != nil {
		t.Fatal(err)
	}
	if c.SourceSystemID == c.TargetSystemID {
		t.Fatal("fixture clusters are not independent")
	}
	if err := target.QueryRow(ctx, `SELECT oid FROM pg_database WHERE datname='milvago_identity'`).Scan(&c.TargetDatabaseOID); err != nil {
		t.Fatal(err)
	}
	return &fixture{c, source, target}
}

func (f *fixture) identity(t *testing.T, target bool) *pgx.Conn {
	t.Helper()
	raw := f.config.SourceURL
	if target {
		raw = f.config.TargetURL
	}
	u, _ := url.Parse(raw)
	u.Path = "/milvago_identity"
	conn, err := pgx.Connect(context.Background(), u.String())
	if err != nil {
		t.Fatal("identity fixture unavailable")
	}
	t.Cleanup(func() { conn.Close(context.Background()) })
	return conn
}

func (f *fixture) seed(t *testing.T) {
	t.Helper()
	conn := f.identity(t, false)
	_, err := conn.Exec(context.Background(), `SET ROLE milvago_identity;
 CREATE TABLE public.user_entity(id bigint PRIMARY KEY,username text NOT NULL,credential bytea NOT NULL,disabled boolean NOT NULL);
 CREATE TABLE public.user_session(id bigint PRIMARY KEY,user_id bigint REFERENCES public.user_entity(id),payload jsonb NOT NULL);
 INSERT INTO public.user_entity SELECT n,'fixture-'||n,convert_to('credential-'||n,'UTF8'),n%7=0 FROM generate_series(1,8000)n;
 INSERT INTO public.user_session SELECT n,n,jsonb_build_object('token','fixture-'||n,'revoked',n%5=0) FROM generate_series(1,8000)n;
 RESET ROLE;`)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close(context.Background())
}

func fingerprint(t *testing.T, conn *pgx.Conn) string {
	t.Helper()
	var value string
	if err := conn.QueryRow(context.Background(), `SELECT md5(string_agg(u.id::text||u.username||encode(u.credential,'hex')||u.disabled::text||s.payload::text,',' ORDER BY u.id))
 FROM public.user_entity u JOIN public.user_session s ON s.user_id=u.id`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func TestConfigRefusesAmbiguousCredentialsAndBindings(t *testing.T) {
	c := Config{SourceURL: "postgres://admin:source@127.0.0.1:5432/postgres?sslmode=disable", TargetURL: "postgres://admin:target@127.0.0.1:5433/milvago_identity?sslmode=disable",
		Instance: strings.Repeat("a", 64), SourceSystemID: "123", TargetSystemID: "456", TargetDatabaseOID: 42, ToolsDirectory: t.TempDir(), ScratchDirectory: t.TempDir()}
	if _, _, err := c.connections(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Instance = "image/png" }, func(c *Config) { c.TargetSystemID = c.SourceSystemID }, func(c *Config) { c.TargetDatabaseOID = 0 },
		func(c *Config) { c.SourceURL += "&host=other" }, func(c *Config) { c.SourceURL += "&sslmode=disable" },
		func(c *Config) { c.TargetURL = strings.Replace(c.TargetURL, ":target@", ":source@", 1) }, func(c *Config) { c.ToolsDirectory = "relative" },
		func(c *Config) { c.SourceURL = strings.Replace(c.SourceURL, "admin:", "admin%0Ainjected:", 1) },
		func(c *Config) { c.SourceURL = strings.Replace(c.SourceURL, "127.0.0.1:", "127.0.0.1,127.0.0.2:", 1) },
	} {
		next := c
		mutate(&next)
		if _, _, err := next.connections(); !errors.Is(err, ErrConfiguration) {
			t.Fatal("unsafe configuration accepted")
		}
	}
}

func TestBindingCatalogDriftIsRefused(t *testing.T) {
	for name, mutation := range map[string]string{
		"schema_access":  `GRANT USAGE ON SCHEMA milvago_identity_storage TO PUBLIC`,
		"table_access":   `GRANT SELECT ON milvago_identity_storage.binding TO milvago_identity`,
		"force_rls":      `ALTER TABLE milvago_identity_storage.binding NO FORCE ROW LEVEL SECURITY`,
		"rls":            `ALTER TABLE milvago_identity_storage.binding DISABLE ROW LEVEL SECURITY`,
		"schema_owner":   `ALTER SCHEMA milvago_identity_storage OWNER TO milvago_identity`,
		"policy":         `CREATE POLICY unexpected ON milvago_identity_storage.binding TO milvago_identity USING(true)`,
		"constraint":     `ALTER TABLE milvago_identity_storage.binding DROP CONSTRAINT binding_phase_check`,
		"replaced_check": `ALTER TABLE milvago_identity_storage.binding DROP CONSTRAINT binding_phase_check; ALTER TABLE milvago_identity_storage.binding ADD CONSTRAINT binding_phase_check CHECK(true)`,
		"column_grant":   `GRANT SELECT(instance) ON milvago_identity_storage.binding TO milvago_identity`,
		"primary_key":    `ALTER TABLE milvago_identity_storage.binding DROP CONSTRAINT binding_pkey`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, false)
			if err := Prepare(context.Background(), f.config); err != nil {
				t.Fatal(err)
			}
			conn := f.identity(t, true)
			if _, err := conn.Exec(context.Background(), mutation); err != nil {
				t.Fatal(err)
			}
			if err := Check(context.Background(), f.config); !errors.Is(err, ErrEvidence) {
				t.Fatal("altered private migration catalog accepted", err)
			}
		})
	}
}

func TestExecutableTargetIsNotEmpty(t *testing.T) {
	f := newFixture(t, false)
	conn := f.identity(t, true)
	if _, err := conn.Exec(context.Background(), `CREATE FUNCTION public.unexpected() RETURNS integer LANGUAGE sql AS 'SELECT 1'`); err != nil {
		t.Fatal(err)
	}
	if err := Prepare(context.Background(), f.config); !errors.Is(err, ErrEvidence) {
		t.Fatal("target containing executable objects admitted as empty", err)
	}
}

func TestCheckCannotBootstrapAnUnpreparedTarget(t *testing.T) {
	f := newFixture(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := Check(ctx, f.config); !errors.Is(err, ErrEvidence) {
		t.Fatal("check bootstrapped an unknown target", err)
	}
	conn := f.identity(t, true)
	var absent bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('milvago_identity_storage.binding') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("check changed storage", err)
	}
}

func TestFreshPrepareAndReadyCheck(t *testing.T) {
	f := newFixture(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := Prepare(ctx, f.config); err != nil {
		t.Fatal("fresh preparation", err)
	}
	if err := Check(ctx, f.config); err != nil {
		t.Fatal("fresh ready check", err)
	}
}

func TestCompleteCopyPreservesEightThousandCredentialsAndSessions(t *testing.T) {
	f := newFixture(t, true)
	f.seed(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	before := fingerprint(t, f.identity(t, false))
	if err := Prepare(ctx, f.config); err != nil {
		t.Fatal("complete transfer", err)
	}
	target := f.identity(t, true)
	if after := fingerprint(t, target); after != before {
		t.Fatal("identity data changed during transfer")
	}
	var count int
	if err := target.QueryRow(ctx, `SELECT count(*) FROM public.user_entity`).Scan(&count); err != nil || count != 8000 {
		t.Fatal("wrong user count", count, err)
	}
	if _, err := target.Exec(ctx, `INSERT INTO public.user_entity VALUES(9001,'new-after-cutover',decode('aa','hex'),false)`); err != nil {
		t.Fatal(err)
	}
	if err := Prepare(ctx, f.config); err != nil {
		t.Fatal("ready replay", err)
	}
	if err := target.QueryRow(ctx, `SELECT count(*) FROM public.user_entity`).Scan(&count); err != nil || count != 8001 {
		t.Fatal("replay reset current identity", err)
	}
	if err := Check(ctx, f.config); err != nil {
		t.Fatal("ready check", err)
	}
	var sourceLogin bool
	if err := f.source.QueryRow(ctx, `SELECT rolcanlogin FROM pg_roles WHERE rolname='milvago_identity'`).Scan(&sourceLogin); err != nil || sourceLogin {
		t.Fatal("legacy identity writer was not fenced", err)
	}
}

func TestInterruptedNativeCopyRollsBackAndCanResume(t *testing.T) {
	f := newFixture(t, true)
	f.seed(t)
	original := f.config.ToolsDirectory
	fake := t.TempDir()
	psql, err := os.ReadFile(filepath.Join(original, "psql"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(fake, "psql"), psql, 0555); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(fake, "pg_dump"), []byte("#!/bin/sh\nprintf 'CREATE TABLE public.partial_fixture(id integer);\\n'\nexit 1\n"), 0555); err != nil {
		t.Fatal(err)
	}
	f.config.ToolsDirectory = fake
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err = Prepare(ctx, f.config); !errors.Is(err, ErrTransfer) {
		t.Fatal("failed native transfer was accepted", err)
	}
	conn := f.identity(t, true)
	var absent bool
	if err = conn.QueryRow(ctx, `SELECT to_regclass('public.partial_fixture') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("failed transfer committed partial data", err)
	}
	conn.Close(context.Background())
	f.config.ToolsDirectory = original
	if err = Prepare(ctx, f.config); err != nil {
		t.Fatal("resume failed", err)
	}
	if err = Check(ctx, f.config); err != nil {
		t.Fatal(err)
	}
}

func TestForeignBindingAndNonemptyTargetRemainUntouched(t *testing.T) {
	f := newFixture(t, true)
	f.seed(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	wrong := f.config
	wrong.TargetDatabaseOID++
	if err := Prepare(ctx, wrong); !errors.Is(err, ErrEvidence) {
		t.Fatal("foreign target OID accepted", err)
	}
	target := f.identity(t, true)
	if _, err := target.Exec(ctx, `CREATE TABLE public.foreign_fixture(id integer); INSERT INTO public.foreign_fixture VALUES(42)`); err != nil {
		t.Fatal(err)
	}
	if err := Prepare(ctx, f.config); !errors.Is(err, ErrEvidence) {
		t.Fatal("nonempty target accepted", err)
	}
	var value int
	if err := target.QueryRow(ctx, `SELECT id FROM public.foreign_fixture`).Scan(&value); err != nil || value != 42 {
		t.Fatal("foreign target was changed", err)
	}
}

func TestUnsupportedSourceIsRefusedBeforeFreezingWriter(t *testing.T) {
	f := newFixture(t, true)
	f.seed(t)
	conn := f.identity(t, false)
	if _, err := conn.Exec(context.Background(), `SET ROLE milvago_identity; CREATE FUNCTION public.unexpected() RETURNS integer LANGUAGE sql AS 'SELECT 1'; RESET ROLE`); err != nil {
		t.Fatal(err)
	}
	conn.Close(context.Background())
	if err := Prepare(context.Background(), f.config); !errors.Is(err, ErrEvidence) {
		t.Fatal("unsupported source accepted", err)
	}
	var login bool
	if err := f.source.QueryRow(context.Background(), `SELECT rolcanlogin FROM pg_roles WHERE rolname='milvago_identity'`).Scan(&login); err != nil || !login {
		t.Fatal("unsupported source writer was changed", err)
	}
}
