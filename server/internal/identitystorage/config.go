package identitystorage

import (
	"errors"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	ErrConfiguration = errors.New("invalid independent identity storage configuration")
	ErrEvidence      = errors.New("identity storage does not match the admitted migration")
	ErrBusy          = errors.New("another identity storage operation is active")
	ErrDatabase      = errors.New("identity storage database operation failed")
	ErrTransfer      = errors.New("identity database transfer did not complete")
)

const Database = "milvago_identity"
const Role = "milvago_identity"
const lockName = "milvago/identity-storage/transfer/v1"

// Expected identities come from the installation record outside PostgreSQL.
// Ordinary startup calls Check; only the installation/resume path calls Prepare.
type Config struct {
	SourceURL, TargetURL                     string
	Instance, SourceSystemID, TargetSystemID string
	TargetDatabaseOID                        uint32
	ToolsDirectory, ScratchDirectory         string
}

var hexID = regexp.MustCompile(`^[a-f0-9]{64}$`)
var systemID = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)

func (c Config) connections() (*pgx.ConnConfig, *pgx.ConnConfig, error) {
	if !hexID.MatchString(c.Instance) || strings.Trim(c.Instance, "0") == "" ||
		!systemID.MatchString(c.SourceSystemID) || !systemID.MatchString(c.TargetSystemID) ||
		c.SourceSystemID == c.TargetSystemID || c.TargetDatabaseOID == 0 ||
		!filepath.IsAbs(c.ToolsDirectory) || !filepath.IsAbs(c.ScratchDirectory) {
		return nil, nil, ErrConfiguration
	}
	return coordinates(c.SourceURL, c.TargetURL)
}

func coordinates(sourceURL, targetURL string) (*pgx.ConnConfig, *pgx.ConnConfig, error) {
	parse := func(raw, database string) (*pgx.ConnConfig, error) {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Hostname() == "" || u.User == nil || u.User.Username() == "" ||
			u.Path != "/"+database || u.Fragment != "" || u.Opaque != "" {
			return nil, ErrConfiguration
		}
		if strings.ContainsAny(u.Hostname(), ",*/\\\x00\r\n") || strings.ContainsAny(u.User.Username(), "*\x00\r\n") {
			return nil, ErrConfiguration
		}
		password, ok := u.User.Password()
		if !ok || password == "" || strings.ContainsAny(password, "\x00\r\n") {
			return nil, ErrConfiguration
		}
		allowed := map[string]bool{"sslmode": true, "sslrootcert": true, "sslcert": true, "sslkey": true, "connect_timeout": true}
		query, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return nil, ErrConfiguration
		}
		for name, values := range query {
			if !allowed[name] || len(values) != 1 || values[0] == "" {
				return nil, ErrConfiguration
			}
		}
		cfg, err := pgx.ParseConfig(raw)
		if err != nil {
			return nil, ErrConfiguration
		}
		cfg.ConnectTimeout = minPositive(cfg.ConnectTimeout, 5*time.Second)
		cfg.RuntimeParams = map[string]string{"application_name": "milvago-identity-storage", "synchronous_commit": "on", "client_min_messages": "warning",
			"search_path": "pg_catalog,pg_temp", "statement_timeout": "10000", "lock_timeout": "3000"}
		return cfg, nil
	}
	source, err := parse(sourceURL, "postgres")
	if err != nil {
		return nil, nil, err
	}
	target, err := parse(targetURL, Database)
	if err != nil {
		return nil, nil, err
	}
	if source.Password == target.Password {
		return nil, nil, ErrConfiguration
	}
	return source, target, nil
}

func minPositive(a, b time.Duration) time.Duration {
	if a <= 0 || a > b {
		return b
	}
	return a
}
