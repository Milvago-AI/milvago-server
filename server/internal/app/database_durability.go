package app

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var errDatabaseCommitUncertain = errors.New("database commit confirmation is uncertain")

const databaseDurabilityStateKey = "milvago.database.durability"

type databaseDurabilityState struct{ uncertain atomic.Bool }

func connectionDurability(conn *pgconn.PgConn) *databaseDurabilityState {
	if state, ok := conn.CustomData()[databaseDurabilityStateKey].(*databaseDurabilityState); ok {
		return state
	}
	state := &databaseDurabilityState{}
	conn.CustomData()[databaseDurabilityStateKey] = state
	return state
}

// PostgreSQL may finish COMMIT with a warning after cancellation of its SyncRep
// wait. SQLSTATE and unlocalized severity survive lc_messages changes. Generic
// SQLSTATE 01000 warnings also fail closed: acknowledging an uncertain write is worse than a
// retry. Never retain the warning text, which can include source values.
func installDatabaseDurabilityGuard(cfg *pgx.ConnConfig) {
	// An operator's asynchronous DSN default must not silently weaken product
	// acknowledgements. Standby topology remains a deployment responsibility.
	if cfg.RuntimeParams == nil {
		cfg.RuntimeParams = make(map[string]string)
	}
	// PostgreSQL folds GUC names and applies named startup parameters after
	// command-line options. Remove differently cased copies to avoid two
	// conflicting values arriving in an unspecified map iteration order.
	for name := range cfg.RuntimeParams {
		if strings.EqualFold(name, "synchronous_commit") || strings.EqualFold(name, "client_min_messages") {
			delete(cfg.RuntimeParams, name)
		}
	}
	cfg.RuntimeParams["synchronous_commit"] = "on"
	// ERROR suppresses the SyncRep warning on the wire. Keep PostgreSQL's
	// default NOTICE threshold so the guard always sees WARNING 01000.
	cfg.RuntimeParams["client_min_messages"] = "notice"
	previous := cfg.OnNotice
	cfg.OnNotice = func(conn *pgconn.PgConn, notice *pgconn.Notice) {
		severity := notice.SeverityUnlocalized
		if severity == "" {
			severity = notice.Severity
		}
		if severity == "WARNING" && notice.Code == "01000" {
			connectionDurability(conn).uncertain.Store(true)
		}
		if previous != nil {
			previous(conn, notice)
		}
	}
}

func releaseDatabaseConnection(conn *pgxpool.Conn, state *databaseDurabilityState) {
	if state.uncertain.Load() {
		// Do not reset this flag on a pooled connection: a later request must not
		// consume a warning belonging to an earlier uncertain transaction.
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		_ = conn.Conn().Close(cleanup)
		stop()
	}
	conn.Release()
}

func beginDatabaseTx(ctx context.Context, pool *pgxpool.Pool) (pgx.Tx, error) {
	return beginDatabaseTxOptions(ctx, pool, pgx.TxOptions{})
}

func beginDatabaseTxOptions(ctx context.Context, pool *pgxpool.Pool, options pgx.TxOptions) (pgx.Tx, error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	state := connectionDurability(conn.Conn().PgConn())
	if state.uncertain.Load() {
		releaseDatabaseConnection(conn, state)
		return nil, errDatabaseCommitUncertain
	}
	tx, err := conn.BeginTx(ctx, options)
	if err != nil {
		releaseDatabaseConnection(conn, state)
		return nil, err
	}
	return &databaseDurableTx{Tx: tx, state: state, release: func() { releaseDatabaseConnection(conn, state) }}, nil
}

type databaseDurableTx struct {
	pgx.Tx
	state   *databaseDurabilityState
	release func()
	closed  bool
}

func (t *databaseDurableTx) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := t.Tx.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return &databaseDurableTx{Tx: tx, state: t.state}, nil
}

func (t *databaseDurableTx) Commit(ctx context.Context) error {
	if t.closed {
		return pgx.ErrTxClosed
	}
	t.closed = true
	if t.release != nil {
		defer t.release()
	}
	if t.state.uncertain.Load() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		_ = t.Tx.Rollback(cleanup)
		stop()
		return errDatabaseCommitUncertain
	}
	err := t.Tx.Commit(ctx)
	// Keep exclusive ownership through this check. pgxpool.Tx.Commit would
	// release first, allowing another request to race the warning inspection.
	if t.state.uncertain.Load() {
		return errDatabaseCommitUncertain
	}
	return err
}

func (t *databaseDurableTx) Rollback(ctx context.Context) error {
	if t.closed {
		return pgx.ErrTxClosed
	}
	t.closed = true
	if t.release != nil {
		defer t.release()
	}
	return t.Tx.Rollback(ctx)
}

// Autocommit SQL functions can mutate admission state too. Retain their exact
// one-statement protocol, including draining ReadyForQuery before inspection.
func guardedDatabaseQueryRow(ctx context.Context, pool *pgxpool.Pool, query string, args ...any) pgx.Row {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return &databaseDurableRow{err: err}
	}
	state := connectionDurability(conn.Conn().PgConn())
	if state.uncertain.Load() {
		releaseDatabaseConnection(conn, state)
		return &databaseDurableRow{err: errDatabaseCommitUncertain}
	}
	return &databaseDurableRow{row: conn.QueryRow(ctx, query, args...), conn: conn, state: state}
}

type databaseDurableRow struct {
	row   pgx.Row
	conn  *pgxpool.Conn
	state *databaseDurabilityState
	err   error
}

func (r *databaseDurableRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if r.conn == nil {
		return pgx.ErrTxClosed
	}
	conn := r.conn
	r.conn = nil
	defer releaseDatabaseConnection(conn, r.state)
	err := r.row.Scan(dest...)
	if r.state.uncertain.Load() {
		return errDatabaseCommitUncertain
	}
	return err
}

func guardedDatabaseExec(ctx context.Context, pool *pgxpool.Pool, query string, args ...any) (pgconn.CommandTag, error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	state := connectionDurability(conn.Conn().PgConn())
	defer releaseDatabaseConnection(conn, state)
	if state.uncertain.Load() {
		return pgconn.CommandTag{}, errDatabaseCommitUncertain
	}
	tag, err := conn.Exec(ctx, query, args...)
	if state.uncertain.Load() {
		return pgconn.CommandTag{}, errDatabaseCommitUncertain
	}
	return tag, err
}
