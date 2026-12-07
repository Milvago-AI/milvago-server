package identitystorage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
)

func admitSource(ctx context.Context, c Config) error {
	cfg, _, err := c.connections()
	if err != nil {
		return err
	}
	cfg.Database = Database
	d, err := open(ctx, cfg)
	if err != nil {
		return err
	}
	defer d.close()
	var safe bool
	err = d.conn.QueryRow(ctx, `SELECT
  NOT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname NOT IN('public','information_schema') AND nspname !~ '^pg_')
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public')
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND NOT t.tgisinternal)
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_largeobject_metadata)
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'
   AND (c.relkind NOT IN('r','p','i','I','S') OR c.relrowsecurity OR c.relowner<>'milvago_identity'::regrole))
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
   CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(c.relacl,pg_catalog.acldefault(CASE WHEN c.relkind='S' THEN 'S'::"char" ELSE 'r'::"char" END,c.relowner))) a
   WHERE n.nspname='public' AND c.relkind IN('r','p','S') AND a.grantee<>c.relowner)
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute x JOIN pg_catalog.pg_class c ON c.oid=x.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
   CROSS JOIN LATERAL pg_catalog.aclexplode(x.attacl) a WHERE n.nspname='public' AND a.grantee<>c.relowner)
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace n CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(n.nspacl,pg_catalog.acldefault('n',n.nspowner))) a
   WHERE n.nspname='public' AND a.privilege_type='CREATE' AND a.grantee NOT IN('milvago_identity'::regrole,'pg_database_owner'::regrole,current_user::regrole))
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(d.datacl,pg_catalog.acldefault('d',d.datdba))) a
   WHERE d.datname=current_database() AND a.grantee NOT IN(d.datdba,current_user::regrole))
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_extension WHERE extname<>'plpgsql')`).Scan(&safe)
	if err != nil || !safe {
		return ErrEvidence
	}
	return nil
}

type silentOutput struct{ wrote atomic.Bool }

func (s *silentOutput) Write(p []byte) (int, error) {
	if len(p) > 0 {
		s.wrote.Store(true)
	}
	return len(p), nil
}

func nativeEnv(c Config, cfg *pgx.ConnConfig, passfile, home string) []string {
	values := []string{"PATH=" + c.ToolsDirectory + ":/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + home, "LC_ALL=C", "PGPASSFILE=" + passfile,
		"PGCONNECT_TIMEOUT=5", "PGOPTIONS=-c synchronous_commit=on -c client_min_messages=warning -c lock_timeout=5000"}
	raw := c.SourceURL
	if cfg.Database == Database {
		raw = c.TargetURL
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return nil
	}
	for name, variable := range map[string]string{"sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT", "sslcert": "PGSSLCERT", "sslkey": "PGSSLKEY"} {
		if value := query.Get(name); value != "" {
			values = append(values, variable+"="+value)
		}
	}
	return values
}

func tool(c Config, name string) (string, error) {
	path := filepath.Join(c.ToolsDirectory, name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&0022 != 0 {
		return "", ErrConfiguration
	}
	return path, nil
}

func connectionArgs(cfg *pgx.ConnConfig) []string {
	return []string{"--host", cfg.Host, "--port", strconv.Itoa(int(cfg.Port)), "--username", cfg.User, "--dbname", Database, "--no-password"}
}

func passLine(cfg *pgx.ConnConfig) string {
	escape := strings.NewReplacer(`\`, `\\`, `:`, `\:`)
	return escape.Replace(cfg.Host) + ":" + strconv.Itoa(int(cfg.Port)) + ":" + Database + ":" + escape.Replace(cfg.User) + ":" + escape.Replace(cfg.Password) + "\n"
}

func monitor(ctx context.Context, cancel context.CancelFunc, source, target *databaseConn) func() {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			for _, entry := range []struct {
				db   *databaseConn
				mode string
			}{{source, "ExclusiveLock"}, {target, "ShareLock"}} {
				check, end := context.WithTimeout(ctx, time.Second)
				var held bool
				err := entry.db.conn.QueryRow(check, `WITH k AS(SELECT pg_catalog.hashtextextended($1,0) AS value)
     SELECT NOT pg_catalog.pg_is_in_recovery() AND EXISTS(SELECT 1 FROM pg_catalog.pg_locks l CROSS JOIN k
      WHERE l.pid=pg_catalog.pg_backend_pid() AND l.locktype='advisory' AND l.mode=$2 AND l.granted
       AND l.classid=((k.value>>32)&4294967295)::oid AND l.objid=(k.value&4294967295)::oid AND l.objsubid=1)`, lockName, entry.mode).Scan(&held)
				end()
				if err != nil || !held {
					cancel()
					return
				}
			}
		}
	}()
	return func() { close(stop); <-done }
}

func transfer(ctx context.Context, c Config, source, target *databaseConn) error {
	dumpPath, err := tool(c, "pg_dump")
	if err != nil {
		return err
	}
	psqlPath, err := tool(c, "psql")
	if err != nil {
		return err
	}
	sourceConfig, targetConfig, err := c.connections()
	if err != nil {
		return err
	}
	info, err := os.Lstat(c.ScratchDirectory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrConfiguration
	}
	directory, err := os.MkdirTemp(c.ScratchDirectory, "identity-transfer-")
	if err != nil {
		return ErrConfiguration
	}
	defer os.RemoveAll(directory)
	passfile := filepath.Join(directory, "pgpass")
	if err = os.WriteFile(passfile, []byte(passLine(sourceConfig)+passLine(targetConfig)), 0600); err != nil {
		return ErrConfiguration
	}
	// The native client retains a shared transaction lock if this supervisor dies.
	if _, err = target.conn.Exec(ctx, `SELECT pg_catalog.pg_advisory_lock_shared(pg_catalog.hashtextextended($1,0))`, lockName); err != nil {
		return ErrDatabase
	}
	var released bool
	if err = target.conn.QueryRow(ctx, `SELECT pg_catalog.pg_advisory_unlock(pg_catalog.hashtextextended($1,0))`, lockName).Scan(&released); err != nil || !released {
		return ErrDatabase
	}
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := monitor(work, cancel, source, target)
	hash, err := copyNative(work, c, dumpPath, psqlPath, sourceConfig, targetConfig, passfile, directory)
	stop()
	if err != nil {
		return err
	}
	b, err := readBinding(ctx, target, c)
	if err != nil || b.phase != "ready" || b.hash != hash {
		return ErrEvidence
	}
	return target.confirm(ctx, c)
}

func copyNative(ctx context.Context, c Config, dumpPath, psqlPath string, source, target *pgx.ConnConfig, passfile, directory string) (string, error) {
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	psql := exec.CommandContext(work, psqlPath, append(connectionArgs(target), "-X", "--set", "ON_ERROR_STOP=1", "--set", "VERBOSITY=sqlstate")...)
	dump := exec.CommandContext(work, dumpPath, append(connectionArgs(source), "--format=plain", "--no-owner", "--no-privileges")...)
	psql.Env = nativeEnv(c, target, passfile, directory)
	dump.Env = nativeEnv(c, source, passfile, directory)
	psql.WaitDelay = 3 * time.Second
	dump.WaitDelay = 3 * time.Second
	var errors silentOutput
	psql.Stdout = io.Discard
	psql.Stderr = &errors
	dump.Stderr = &errors
	input, err := psql.StdinPipe()
	if err != nil {
		return "", ErrTransfer
	}
	defer input.Close()
	output, err := dump.StdoutPipe()
	if err != nil {
		return "", ErrTransfer
	}
	defer output.Close()
	if err = psql.Start(); err != nil {
		return "", ErrTransfer
	}
	defer func() { cancel(); _ = input.Close() }()
	prefix := fmt.Sprintf(`BEGIN;
SELECT pg_catalog.pg_advisory_xact_lock_shared(pg_catalog.hashtextextended('%s',0));
DO $guard$ BEGIN IF NOT EXISTS(SELECT 1 FROM milvago_identity_storage.binding WHERE singleton AND phase='prepared'
 AND instance='%s' AND source_system_id='%s' AND target_system_id='%s' AND target_database_oid=%d::oid)
 THEN RAISE EXCEPTION 'identity transfer admission refused'; END IF; END $guard$;
SET ROLE milvago_identity;
`, lockName, c.Instance, c.SourceSystemID, c.TargetSystemID, c.TargetDatabaseOID)
	if _, err = io.WriteString(input, prefix); err != nil {
		cancel()
		_ = psql.Wait()
		return "", ErrTransfer
	}
	if err = dump.Start(); err != nil {
		cancel()
		_ = psql.Wait()
		return "", ErrTransfer
	}
	digest := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(input, digest), output)
	dumpErr := dump.Wait()
	if copyErr != nil || dumpErr != nil || errors.wrote.Load() {
		cancel()
		_ = input.Close()
		_ = psql.Wait()
		return "", ErrTransfer
	}
	checksum := hex.EncodeToString(digest.Sum(nil))
	suffix := fmt.Sprintf(`
RESET ROLE;
DO $finish$ DECLARE affected bigint; BEGIN
 UPDATE milvago_identity_storage.binding SET phase='ready',snapshot_hash='%s' WHERE singleton AND phase='prepared' AND instance='%s';
 GET DIAGNOSTICS affected=ROW_COUNT; IF affected<>1 THEN RAISE EXCEPTION 'identity transfer completion refused'; END IF;
END $finish$;
ALTER ROLE milvago_identity LOGIN;
COMMIT;
`, checksum, c.Instance)
	if _, err = io.WriteString(input, suffix); err != nil {
		cancel()
		_ = input.Close()
		_ = psql.Wait()
		return "", ErrTransfer
	}
	if err = input.Close(); err != nil {
		cancel()
		_ = psql.Wait()
		return "", ErrTransfer
	}
	if err = psql.Wait(); err != nil || errors.wrote.Load() {
		return "", ErrTransfer
	}
	return checksum, nil
}
