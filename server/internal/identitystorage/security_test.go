package identitystorage

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestSourceColumnWriterIsRejectedBeforeFreeze(t *testing.T) {
	f := newFixture(t, true)
	f.seed(t)
	conn := f.identity(t, false)
	ctx := context.Background()
	if _, err := conn.Exec(ctx, `CREATE ROLE fixture_column_writer; GRANT UPDATE(username) ON public.user_entity TO fixture_column_writer`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		conn.Exec(ctx, `REVOKE UPDATE(username) ON public.user_entity FROM fixture_column_writer; DROP ROLE fixture_column_writer`)
	})
	if err := Prepare(ctx, f.config); !errors.Is(err, ErrEvidence) {
		t.Fatal("source column writer admitted", err)
	}
	var login bool
	if err := f.source.QueryRow(ctx, `SELECT rolcanlogin FROM pg_roles WHERE rolname='milvago_identity'`).Scan(&login); err != nil || !login {
		t.Fatal("unadmitted source was frozen", err)
	}
}

func TestFreshBindingRejectsLaterLegacyDatabase(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()
	if err := Prepare(ctx, f.config); err != nil {
		t.Fatal(err)
	}
	if _, err := f.source.Exec(ctx, `CREATE DATABASE milvago_identity OWNER milvago_identity`); err != nil {
		t.Fatal(err)
	}
	if err := Prepare(ctx, f.config); !errors.Is(err, ErrEvidence) {
		t.Fatal("a new legacy source was silently adopted", err)
	}
	if err := Check(ctx, f.config); !errors.Is(err, ErrEvidence) {
		t.Fatal("a divergent source was accepted on restart", err)
	}
	var login bool
	if err := f.source.QueryRow(ctx, `SELECT rolcanlogin FROM pg_roles WHERE rolname='milvago_identity'`).Scan(&login); err != nil || !login {
		t.Fatal("unrelated source was changed", err)
	}
}

func TestCurrentSourceMembershipIsRechecked(t *testing.T) {
	f := newFixture(t, true)
	f.seed(t)
	ctx := context.Background()
	if err := Prepare(ctx, f.config); err != nil {
		t.Fatal(err)
	}
	if _, err := f.source.Exec(ctx, `CREATE ROLE fixture_source_member; GRANT milvago_identity TO fixture_source_member`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.source.Exec(ctx, `DROP ROLE fixture_source_member`) })
	if err := Check(ctx, f.config); !errors.Is(err, ErrEvidence) {
		t.Fatal("source role membership was ignored", err)
	}
}

func TestNativeEnvironmentKeepsSourceAndTargetTLSSeparate(t *testing.T) {
	c := Config{SourceURL: "postgres://admin:source@127.0.0.1:5432/postgres?sslmode=disable", TargetURL: "postgres://admin:target@127.0.0.1:5433/milvago_identity?sslmode=disable",
		Instance: strings.Repeat("a", 64), SourceSystemID: "123", TargetSystemID: "456", TargetDatabaseOID: 42, ToolsDirectory: t.TempDir(), ScratchDirectory: t.TempDir()}
	source, target, err := c.connections()
	if err != nil {
		t.Fatal(err)
	}
	// This tests native argument propagation, without reading synthetic CA paths.
	c.SourceURL = strings.Replace(c.SourceURL, "sslmode=disable", "sslmode=verify-full&sslrootcert=/source-ca", 1)
	c.TargetURL = strings.Replace(c.TargetURL, "sslmode=disable", "sslmode=verify-full&sslrootcert=/target-ca", 1)
	for _, entry := range []struct {
		config      *pgx.ConnConfig
		certificate string
	}{{source, "/source-ca"}, {target, "/target-ca"}} {
		env := strings.Join(nativeEnv(c, entry.config, "/private/pgpass", "/private/home"), "\n")
		if !strings.Contains(env, "PGSSLROOTCERT="+entry.certificate+"\n") && !strings.HasSuffix(env, "PGSSLROOTCERT="+entry.certificate) {
			t.Fatal("native client used the wrong TLS trust")
		}
		if strings.Contains(env, "postgres://") || strings.Contains(env, "PGPASSWORD=") {
			t.Fatal("native credentials escaped the passfile")
		}
	}
}
