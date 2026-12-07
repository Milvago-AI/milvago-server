// Command discovery-fixture initializes only the named disposable CI database.
package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func main() {
	address := os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL")
	parsed, err := url.Parse(address)
	if err != nil || parsed.User == nil || parsed.User.Username() != "fixture_admin" || parsed.Path != "/milvago_test" || (parsed.Hostname() != "database" && parsed.Hostname() != "localhost" && parsed.Hostname() != "127.0.0.1") {
		fmt.Fprintln(os.Stderr, "requires the isolated fixture_admin@database/milvago_test CI database")
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	var connection *pgx.Conn
	for ctx.Err() == nil {
		connection, err = pgx.Connect(ctx, address)
		if err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err == nil {
		defer connection.Close(context.Background())
		_, err = connection.Exec(ctx, `
CREATE ROLE milvago_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD 'fixture-runtime';
CREATE ROLE milvago_migration LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD 'fixture-migration';
CREATE ROLE milvago_lookup NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE milvago_projector LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT CONNECTION LIMIT 4 PASSWORD 'fixture-projector';
GRANT milvago_lookup TO milvago_migration;
ALTER DATABASE milvago_test OWNER TO milvago_migration;
ALTER SCHEMA public OWNER TO milvago_migration;
GRANT USAGE ON SCHEMA public TO milvago_runtime;
`)
	}
	if err == nil && os.Getenv("MILVAGO_NATIVE_FIXTURE") != "" {
		if os.Getenv("MILVAGO_NATIVE_FIXTURE") != "1" {
			err = fmt.Errorf("invalid native fixture mode")
		} else {
			err = initializeNativeFixture(ctx, connection)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "disposable discovery database initialization failed")
		os.Exit(1)
	}
}

func initializeNativeFixture(ctx context.Context, connection *pgx.Conn) error {
	prefix := os.Getenv("MILVAGO_NATIVE_FIXTURE_DIRECTORY")
	if !filepath.IsAbs(prefix) || filepath.Clean(prefix) != prefix || len(prefix) > 4096 || strings.ContainsAny(prefix, ":$\\\x00\r\n") {
		return fmt.Errorf("invalid disposable native fixture directory")
	}
	tx, err := connection.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	control := prefix + ":$system"
	library := prefix + "/extension:$libdir"
	if _, err = tx.Exec(ctx, `SELECT set_config('extension_control_path',$1,true),set_config('dynamic_library_path',$2,true)`, control, library); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `CREATE EXTENSION milvago_lockcheck WITH SCHEMA pg_catalog VERSION '1.0';
 GRANT EXECUTE ON FUNCTION pg_catalog.milvago_advisory_lock_held(bigint,boolean) TO milvago_migration`); err != nil {
		return err
	}
	for _, name := range []string{"extension_control_path", "dynamic_library_path"} {
		if _, err = tx.Exec(ctx, `ALTER DATABASE milvago_test SET `+pgx.Identifier{name}.Sanitize()+` FROM CURRENT`); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
