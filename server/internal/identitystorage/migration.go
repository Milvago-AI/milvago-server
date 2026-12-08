package identitystorage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type databaseConn struct {
	conn      *pgx.Conn
	uncertain atomic.Bool
}
type binding struct {
	present, sourcePresent bool
	phase, hash            string
}

func open(ctx context.Context, cfg *pgx.ConnConfig) (*databaseConn, error) {
	db := &databaseConn{}
	cfg = cfg.Copy()
	cfg.OnNotice = func(_ *pgconn.PgConn, n *pgconn.Notice) {
		if n.Code == "01000" {
			db.uncertain.Store(true)
		}
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, ErrDatabase
	}
	db.conn = conn
	return db, nil
}
func (d *databaseConn) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = d.conn.Close(ctx)
}
func (d *databaseConn) commit(ctx context.Context, tx pgx.Tx) error {
	if d.uncertain.Load() {
		_ = tx.Rollback(ctx)
		return ErrDatabase
	}
	if err := tx.Commit(ctx); err != nil || d.uncertain.Load() {
		return ErrDatabase
	}
	return nil
}
func (d *databaseConn) confirm(ctx context.Context, c Config) error {
	tx, err := d.conn.Begin(ctx)
	if err != nil {
		return ErrDatabase
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT pg_catalog.pg_logical_emit_message(true,'milvago/identity-storage/v1',$1::text)`, c.Instance); err != nil {
		return ErrDatabase
	}
	return d.commit(ctx, tx)
}

func serverIdentity(ctx context.Context, d *databaseConn, expected string, oid uint32) error {
	var valid bool
	err := d.conn.QueryRow(ctx, `SELECT current_user=session_user AND r.rolsuper
  AND NOT pg_catalog.pg_is_in_recovery() AND current_setting('server_version_num')::integer BETWEEN 190000 AND 199999
  AND current_setting('fsync')='on' AND current_setting('full_page_writes')='on'
  AND (SELECT system_identifier::text FROM pg_catalog.pg_control_system())=$1
  AND ($2::oid=0 OR (SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())=$2::oid)
  FROM pg_catalog.pg_roles r WHERE rolname=current_user`, expected, oid).Scan(&valid)
	if err != nil || !valid {
		return ErrEvidence
	}
	return nil
}

func lock(ctx context.Context, d *databaseConn) error {
	var held bool
	if err := d.conn.QueryRow(ctx, `SELECT pg_catalog.pg_try_advisory_lock(pg_catalog.hashtextextended($1,0))`, lockName).Scan(&held); err != nil {
		return ErrDatabase
	}
	if !held {
		return ErrBusy
	}
	return nil
}

func readBinding(ctx context.Context, d *databaseConn, c Config) (binding, error) {
	var exists bool
	if err := d.conn.QueryRow(ctx, `SELECT pg_catalog.to_regclass('milvago_identity_storage.binding') IS NOT NULL`).Scan(&exists); err != nil {
		return binding{}, ErrDatabase
	}
	if !exists {
		return binding{}, nil
	}
	if err := bindingCatalog(ctx, d); err != nil {
		return binding{}, err
	}
	var b binding
	var valid bool
	err := d.conn.QueryRow(ctx, `SELECT version=1 AND instance=$1 AND source_system_id=$2 AND target_system_id=$3 AND target_database_oid=$4,
  source_present,phase,coalesce(snapshot_hash,'') FROM milvago_identity_storage.binding WHERE singleton`, c.Instance, c.SourceSystemID, c.TargetSystemID, c.TargetDatabaseOID).Scan(&valid, &b.sourcePresent, &b.phase, &b.hash)
	if err != nil || !valid || (b.phase != "prepared" && b.phase != "ready") || (b.phase == "ready" && !hexID.MatchString(b.hash)) || (b.phase == "prepared" && b.hash != "") {
		return binding{}, ErrEvidence
	}
	b.present = true
	return b, nil
}

func emptyTarget(ctx context.Context, d *databaseConn) error {
	var empty bool
	err := d.conn.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname NOT IN('pg_catalog','information_schema','milvago_identity_storage') AND n.nspname !~ '^pg_toast' AND n.nspname !~ '^pg_temp')
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public')
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname='public')
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname NOT IN('public','information_schema','milvago_identity_storage') AND nspname !~ '^pg_')
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_extension WHERE extname<>'plpgsql')
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_event_trigger)
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_publication)
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_subscription WHERE subdbid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database()))`).Scan(&empty)
	if err != nil || !empty {
		return ErrEvidence
	}
	return nil
}

func targetRole(ctx context.Context, d *databaseConn, ready bool) error {
	var valid bool
	err := d.conn.QueryRow(ctx, `SELECT r.rolcanlogin=$1 AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members WHERE member=r.oid OR roleid=r.oid)
  AND (SELECT datdba FROM pg_catalog.pg_database WHERE datname=current_database())=r.oid
  FROM pg_catalog.pg_roles r WHERE rolname='milvago_identity'`, ready).Scan(&valid)
	if err != nil || !valid {
		return ErrEvidence
	}
	return nil
}

func sourceExists(ctx context.Context, d *databaseConn) (bool, error) {
	var exists bool
	err := d.conn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE datname='milvago_identity')`).Scan(&exists)
	if err != nil {
		return false, ErrDatabase
	}
	return exists, nil
}

func sourceRole(ctx context.Context, d *databaseConn, frozen bool) error {
	var valid bool
	err := d.conn.QueryRow(ctx, `SELECT NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members WHERE member=r.oid OR roleid=r.oid)
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE datdba=r.oid AND datname<>'milvago_identity')
  AND (SELECT datdba FROM pg_catalog.pg_database WHERE datname='milvago_identity')=r.oid
  AND (NOT $1::boolean OR NOT r.rolcanlogin)
  FROM pg_catalog.pg_roles r WHERE rolname='milvago_identity'`, frozen).Scan(&valid)
	if err != nil || !valid {
		return ErrEvidence
	}
	return nil
}

func freezeSource(ctx context.Context, d *databaseConn, c Config) error {
	if err := sourceRole(ctx, d, false); err != nil {
		return err
	}
	tx, err := d.conn.Begin(ctx)
	if err != nil {
		return ErrDatabase
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `ALTER ROLE milvago_identity NOLOGIN`); err != nil {
		return ErrDatabase
	}
	if err = d.commit(ctx, tx); err != nil {
		return err
	}
	if _, err = d.conn.Exec(ctx, `SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE datname='milvago_identity'`); err != nil {
		return ErrDatabase
	}
	wait, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	for {
		var stopped bool
		if err = d.conn.QueryRow(wait, `SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE datname='milvago_identity')`).Scan(&stopped); err != nil {
			return ErrBusy
		}
		if stopped {
			break
		}
		select {
		case <-wait.Done():
			return ErrBusy
		case <-time.After(10 * time.Millisecond):
		}
	}
	return d.confirm(ctx, c)
}

func connectPair(ctx context.Context, c Config) (*databaseConn, *databaseConn, error) {
	a, b, err := c.connections()
	if err != nil {
		return nil, nil, err
	}
	source, err := open(ctx, a)
	if err != nil {
		return nil, nil, err
	}
	target, err := open(ctx, b)
	if err != nil {
		source.close()
		return nil, nil, err
	}
	fail := func(err error) (*databaseConn, *databaseConn, error) {
		source.close()
		target.close()
		return nil, nil, err
	}
	if err = serverIdentity(ctx, source, c.SourceSystemID, 0); err != nil {
		return fail(err)
	}
	if err = serverIdentity(ctx, target, c.TargetSystemID, c.TargetDatabaseOID); err != nil {
		return fail(err)
	}
	if err = lock(ctx, source); err != nil {
		return fail(err)
	}
	if err = lock(ctx, target); err != nil {
		return fail(err)
	}
	return source, target, nil
}

// Check never creates a migration or enables the target login. It is the only
// operation for automatic restarts; Prepare is explicitly authorized by install.
func Check(ctx context.Context, c Config) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	source, target, err := connectPair(ctx, c)
	if err != nil {
		return err
	}
	defer source.close()
	defer target.close()
	b, err := readBinding(ctx, target, c)
	if err != nil || !b.present || b.phase != "ready" {
		return ErrEvidence
	}
	if err = targetRole(ctx, target, true); err != nil {
		return err
	}
	if exists, e := sourceExists(ctx, source); e != nil {
		return e
	} else if exists != b.sourcePresent {
		return ErrEvidence
	} else if exists {
		if e = sourceRole(ctx, source, true); e != nil {
			return e
		}
	}
	return target.confirm(ctx, c)
}

func Prepare(ctx context.Context, c Config) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	source, target, err := connectPair(ctx, c)
	if err != nil {
		return err
	}
	defer source.close()
	defer target.close()
	b, err := readBinding(ctx, target, c)
	if err != nil {
		return err
	}
	exists, err := sourceExists(ctx, source)
	if err != nil {
		return err
	}
	if b.present && b.sourcePresent != exists {
		return ErrEvidence
	}
	if b.present && b.phase == "ready" {
		if exists {
			if err = freezeSource(ctx, source, c); err != nil {
				return err
			}
		}
		if err = targetRole(ctx, target, true); err != nil {
			return err
		}
		return target.confirm(ctx, c)
	}
	if err = targetRole(ctx, target, false); err != nil {
		return err
	}
	if err = emptyTarget(ctx, target); err != nil {
		return err
	}
	if !b.present {
		tx, e := target.conn.Begin(ctx)
		if e != nil {
			return ErrDatabase
		}
		defer tx.Rollback(ctx)
		if _, e = tx.Exec(ctx, schemaSQL); e != nil {
			return ErrDatabase
		}
		if _, e = tx.Exec(ctx, `INSERT INTO milvago_identity_storage.binding(singleton,version,instance,source_system_id,target_system_id,target_database_oid,source_present,phase)
   VALUES(true,1,$1,$2,$3,$4,$5,'prepared')`, c.Instance, c.SourceSystemID, c.TargetSystemID, c.TargetDatabaseOID, exists); e != nil {
			return ErrDatabase
		}
		if e = target.commit(ctx, tx); e != nil {
			return e
		}
	}
	if exists {
		if err = admitSource(ctx, c); err != nil {
			return err
		}
		if err = freezeSource(ctx, source, c); err != nil {
			return err
		}
		if err = admitSource(ctx, c); err != nil {
			return err
		}
		return transfer(ctx, c, source, target)
	}
	sum := sha256.Sum256(nil)
	tx, err := target.conn.Begin(ctx)
	if err != nil {
		return ErrDatabase
	}
	defer tx.Rollback(ctx)
	updated, err := tx.Exec(ctx, `UPDATE milvago_identity_storage.binding SET phase='ready',snapshot_hash=$1 WHERE singleton AND phase='prepared'`, hex.EncodeToString(sum[:]))
	if err != nil || updated.RowsAffected() != 1 {
		return ErrDatabase
	}
	if _, err = tx.Exec(ctx, `ALTER ROLE milvago_identity LOGIN`); err != nil {
		return ErrDatabase
	}
	if err = target.commit(ctx, tx); err != nil {
		return err
	}
	return target.confirm(ctx, c)
}
