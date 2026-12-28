package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const fixtureResetSQL = `DROP SCHEMA IF EXISTS milvago_storage CASCADE; DROP SCHEMA IF EXISTS milvago_legacy CASCADE; DROP SCHEMA public CASCADE; CREATE SCHEMA public`

// migrateEmptyFixtureDatabase replays every migration on the emptied database.
func migrateEmptyFixtureDatabase(ctx context.Context, c Config) (*pgxpool.Pool, error) {
	owner, err := pgx.Connect(ctx, c.MigrationURL)
	if err != nil {
		return nil, err
	}
	_, err = owner.Exec(ctx, fixtureResetSQL)
	_ = owner.Close(ctx)
	if err != nil {
		return nil, err
	}
	return openFixtureDatabase(ctx, c)
}

// openFreshFixtureDatabase replaces milvago_test by a copy of an already migrated
// database, about ten times faster than the migrations. Without the cluster
// administrator it falls back to them. It ends every connection to milvago_test,
// so call it before opening any other pool.
func openFreshFixtureDatabase(ctx context.Context, c Config) (*pgxpool.Pool, error) {
	address := os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL")
	if address == "" {
		return migrateEmptyFixtureDatabase(ctx, c)
	}
	if err := requireFixtureAdministrator(address, c.MigrationURL, c.DatabaseURL); err != nil {
		return nil, err
	}
	config, err := pgx.ParseConfig(address)
	if err != nil {
		return nil, err
	}
	config.Database = "postgres"
	cluster, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return nil, err
	}
	defer cluster.Close(context.Background())
	template, err := fixtureTemplateName(c)
	if err != nil {
		return nil, err
	}
	var exists bool
	if err = cluster.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=$1)`, template).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		if err = createFixtureTemplate(ctx, cluster, c, template); err != nil {
			return nil, fmt.Errorf("fixture template: %w", err)
		}
	}
	if err = copyFixtureDatabase(ctx, cluster, template, "milvago_test"); err != nil {
		return nil, fmt.Errorf("fixture copy: %w", err)
	}
	return OpenRuntimeDatabase(ctx, c)
}

// requireFixtureAdministrator refuses anything but the disposable cluster: the
// caller drops a database.
func requireFixtureAdministrator(address string, others ...string) error {
	admin, err := url.Parse(address)
	if err != nil || admin.User == nil || admin.User.Username() != "fixture_admin" || admin.Path != "/milvago_test" ||
		!slices.Contains([]string{"database", "localhost", "127.0.0.1", "::1"}, admin.Hostname()) {
		return fmt.Errorf("requires the disposable fixture_admin cluster")
	}
	for _, other := range others {
		if u, err := url.Parse(other); err != nil || u.Host != admin.Host || u.Path != admin.Path {
			return fmt.Errorf("the fixture administrator and the tests use different databases")
		}
	}
	return nil
}

var testBinaryDigest = sync.OnceValues(func() ([]byte, error) {
	path, err := os.Executable()
	if err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	sum := sha256.New()
	_, err = io.Copy(sum, file)
	return sum.Sum(nil), err
})

// The name covers all that shapes the migrated database: the compiled migrations,
// the configuration values they store, and the day, which decides the partitions.
func fixtureTemplateName(c Config) (string, error) {
	binary, err := testBinaryDigest()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%x %q %q %q %q %q %t %s", binary, c.RuntimeRole, c.ProjectorRole, c.OrganizationName,
		c.BootstrapEmail, c.PublicURL, c.ProductionReadmodels, time.Now().UTC().Format(time.DateOnly)))
	return "milvago_fixture_" + hex.EncodeToString(sum[:12]), nil
}

func createFixtureTemplate(ctx context.Context, cluster *pgx.Conn, c Config, template string) error {
	pool, err := migrateEmptyFixtureDatabase(ctx, c)
	if err != nil {
		return err
	}
	pool.Close()
	// A copy needs its source without any connection, including those a previous test left.
	if _, err = cluster.Exec(ctx, `SELECT pg_terminate_backend(pid,5000) FROM pg_stat_activity WHERE datname='milvago_test'`); err != nil {
		return err
	}
	// The final name appears last: an interrupted creation never leaves a usable half template.
	building := template + "_new"
	if err = copyFixtureDatabase(ctx, cluster, "milvago_test", building); err != nil {
		return err
	}
	_, err = cluster.Exec(ctx, fmt.Sprintf(`ALTER DATABASE %[1]s ALLOW_CONNECTIONS false`, pgx.Identifier{building}.Sanitize()))
	if err != nil {
		return err
	}
	_, err = cluster.Exec(ctx, fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s`, pgx.Identifier{building}.Sanitize(), pgx.Identifier{template}.Sanitize()))
	return err
}

// copyFixtureDatabase also replays the database settings, which PostgreSQL does not copy.
func copyFixtureDatabase(ctx context.Context, cluster *pgx.Conn, source, target string) error {
	name := pgx.Identifier{target}.Sanitize()
	if _, err := cluster.Exec(ctx, `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`); err != nil {
		return err
	}
	if _, err := cluster.Exec(ctx, `CREATE DATABASE `+name+` TEMPLATE `+pgx.Identifier{source}.Sanitize()+` OWNER milvago_migration`); err != nil {
		return err
	}
	rows, err := cluster.Query(ctx, `SELECT unnest(setconfig) FROM pg_db_role_setting WHERE setrole=0 AND setdatabase=(SELECT oid FROM pg_database WHERE datname=$1)`, source)
	if err != nil {
		return err
	}
	settings, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, setting := range settings {
		key, value, _ := strings.Cut(setting, "=")
		if _, err = cluster.Exec(ctx, `SELECT set_config($1,$2,false)`, key, value); err != nil {
			return err
		}
		if _, err = cluster.Exec(ctx, `ALTER DATABASE `+name+` SET `+pgx.Identifier{key}.Sanitize()+` FROM CURRENT`); err != nil {
			return err
		}
	}
	// The settings of the copy must not apply to the next statements of this session.
	_, err = cluster.Exec(ctx, `RESET ALL`)
	return err
}

// Every fixture used to repeat these two checks; once is enough.
func TestFixtureMigrationsReplayAndRefuseTheOwnerRole(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := context.Background()
	first := fixtureCatalog(t, f.config)
	reopened, err := openFixtureDatabase(ctx, f.config)
	if err != nil {
		t.Fatalf("idempotent migration restart failed: %v", err)
	}
	reopened.Close()
	// A new installation must not wait for its next restart to get its final schema.
	requireSameCatalog(t, "a second migration", first, fixtureCatalog(t, f.config))
	unsafeConfig := f.config
	unsafeConfig.DatabaseURL = f.migrationURL
	if unsafeDB, err := openFixtureDatabase(ctx, unsafeConfig); err == nil {
		unsafeDB.Close()
		t.Fatal("accepted owner as runtime role")
	}
}

// fixtureCatalog lists what isolates and protects the data, and the settings a copy could lose.
// PostgreSQL numbers the index names of partitions in no fixed order, so they are left out.
func fixtureCatalog(t *testing.T, c Config) []string {
	t.Helper()
	ctx := context.Background()
	owner, err := pgx.Connect(ctx, c.MigrationURL)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	rows, err := owner.Query(ctx, `
SELECT format('relation %s.%s %s %s %s %s %s',n.nspname,r.relname,r.relkind,r.relowner::regrole,r.relrowsecurity,r.relforcerowsecurity,r.relacl)
 FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace WHERE n.nspname !~ '^pg_' AND n.nspname<>'information_schema'
UNION ALL SELECT format('column %s.%s %s',a.attrelid::regclass,a.attname,a.attacl) FROM pg_attribute a WHERE a.attacl IS NOT NULL AND a.attrelid>=16384
UNION ALL SELECT format('policy %s %s %s %s %s %s',p.polrelid::regclass,p.polname,p.polcmd,p.polroles::regrole[],pg_get_expr(p.polqual,p.polrelid),pg_get_expr(p.polwithcheck,p.polrelid)) FROM pg_policy p
UNION ALL SELECT format('function %s %s %s %s %s',p.oid::regprocedure,p.proowner::regrole,p.prosecdef,p.proconfig,p.proacl) FROM pg_proc p WHERE p.oid>=16384
UNION ALL SELECT format('constraint %s %s %s %s',conrelid::regclass,conname,pg_get_constraintdef(oid),convalidated) FROM pg_constraint WHERE conrelid>=16384
UNION ALL SELECT format('index %s %s',regexp_replace(pg_get_indexdef(indexrelid),' INDEX \S+ ON ',' INDEX ON '),indisvalid) FROM pg_index WHERE indexrelid>=16384 AND indrelid NOT IN(SELECT oid FROM pg_class WHERE relkind='t')
UNION ALL SELECT format('schema %s %s %s',nspname,nspowner::regrole,nspacl) FROM pg_namespace WHERE nspname !~ '^pg_(toast|temp)'
UNION ALL SELECT format('trigger %s %s %s',tgrelid::regclass,pg_get_triggerdef(oid),tgenabled) FROM pg_trigger WHERE NOT tgisinternal
UNION ALL SELECT format('database %s %s %s %s',datdba::regrole,datallowconn,datconnlimit,datacl) FROM pg_database WHERE datname=current_database()
UNION ALL SELECT format('setting %s %s',setrole,setconfig) FROM pg_db_role_setting WHERE setdatabase=(SELECT oid FROM pg_database WHERE datname=current_database())
ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}

func TestFixtureCopyKeepsRightsPoliciesAndSettings(t *testing.T) {
	if os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL") == "" {
		t.Skip("requires the disposable cluster administrator")
	}
	f := newSecurityFixture(t)
	copied := fixtureCatalog(t, f.config)
	f.db.Close()
	f.admin.Close()
	migrated, err := migrateEmptyFixtureDatabase(context.Background(), f.config)
	if err != nil {
		t.Fatal(err)
	}
	defer migrated.Close()
	expected := fixtureCatalog(t, f.config)
	if len(expected) < 100 {
		t.Fatalf("the catalog comparison saw only %d objects", len(expected))
	}
	requireSameCatalog(t, "the copy", expected, copied)
}

func requireSameCatalog(t *testing.T, label string, expected, actual []string) {
	t.Helper()
	for _, line := range expected {
		if !slices.Contains(actual, line) {
			t.Errorf("%s lost %s", label, line)
		}
	}
	for _, line := range actual {
		if !slices.Contains(expected, line) {
			t.Errorf("%s added %s", label, line)
		}
	}
}

func TestFixtureCopyRefusesAnyOtherDatabase(t *testing.T) {
	const good = "postgres://fixture_admin:x@localhost:5432/milvago_test"
	if err := requireFixtureAdministrator(good, "postgres://milvago_runtime:x@localhost:5432/milvago_test"); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{
		"", "\x89PNG", "postgres://localhost/milvago_test",
		"postgres://postgres:x@localhost:5432/milvago_test", "postgres://fixture_admin:x@localhost:5432/milvago",
		"postgres://fixture_admin:x@db.example.test:5432/milvago_test", "postgres://fixture_admin:x@localhost.example.test/milvago_test",
	} {
		if requireFixtureAdministrator(address) == nil {
			t.Errorf("accepted %q", address)
		}
	}
	for _, other := range []string{"postgres://a:x@localhost:5433/milvago_test", "postgres://a:x@db.example.test:5432/milvago_test", "postgres://a:x@localhost:5432/milvago", "%"} {
		if requireFixtureAdministrator(good, other) == nil {
			t.Errorf("accepted a different test database %q", other)
		}
	}
}
