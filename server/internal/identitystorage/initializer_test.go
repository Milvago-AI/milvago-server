package identitystorage

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestInitializerRefusesInvalidCredentialsAndExistingData(t *testing.T) {
	f := newFixture(t, false)
	path := os.Getenv("IDENTITY_TEST_INIT_SCRIPT")
	if path == "" {
		if os.Getenv("MILVAGO_REQUIRE_IDENTITY_INTEGRATION") == "1" {
			t.Fatal("real initializer is required")
		}
		t.Skip("requires the isolated PostgreSQL initializer")
	}
	conn := f.identity(t, true)
	if _, err := conn.Exec(context.Background(), `CREATE TABLE public.preserved_fixture(id integer); INSERT INTO public.preserved_fixture VALUES(42)`); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig(f.config.TargetURL)
	if err != nil {
		t.Fatal("invalid initializer fixture")
	}
	for _, material := range []string{"short-fixture", strings.Repeat("fixture-only-", 4)} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		command := exec.CommandContext(ctx, "/bin/sh", path)
		command.Env = []string{"PATH=/usr/lib/postgresql/19/bin:/usr/bin:/bin", "HOME=/scratch/home", "TMPDIR=/scratch/tmp", "PGHOST=127.0.0.1", "PGPORT=5433",
			"POSTGRES_USER=" + cfg.User, "PGPASSWORD=" + cfg.Password, "IDENTITY_DB_PASSWORD=" + material}
		output, err := command.CombinedOutput()
		cancel()
		if err == nil || strings.Contains(string(output), material) {
			t.Error("initializer accepted a forbidden replay or exposed its credential")
		}
	}
	var value int
	if err := conn.QueryRow(context.Background(), `SELECT id FROM public.preserved_fixture`).Scan(&value); err != nil || value != 42 {
		t.Fatal("initializer changed existing identity data")
	}
	var frozen bool
	if err := f.target.QueryRow(context.Background(), `SELECT NOT rolcanlogin AND rolconnlimit=32 FROM pg_roles WHERE rolname='milvago_identity'`).Scan(&frozen); err != nil || !frozen {
		t.Fatal("initializer changed the closed identity role")
	}
}
