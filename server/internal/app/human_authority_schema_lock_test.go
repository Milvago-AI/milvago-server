package app

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type humanAuthoritySchemaPause struct {
	match, endMatch  func(string) bool
	reached, release chan struct{}
	once             sync.Once
	graphReads       atomic.Int32
}

const humanAuthorityGraphStart = `SELECT epoch::text FROM public.membership_recovery_profile WHERE singleton`

type humanAuthoritySchemaSQLKey struct{}

func (p *humanAuthoritySchemaPause) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if d.SQL == humanAuthorityGraphStart {
		p.graphReads.Add(1)
	}
	if p.match != nil && p.match(d.SQL) {
		p.once.Do(func() {
			close(p.reached)
			select {
			case <-p.release:
			case <-ctx.Done():
			}
		})
	}
	return context.WithValue(ctx, humanAuthoritySchemaSQLKey{}, d.SQL)
}
func (p *humanAuthoritySchemaPause) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryEndData) {
	sql, _ := ctx.Value(humanAuthoritySchemaSQLKey{}).(string)
	if d.Err == nil && p.endMatch != nil && p.endMatch(sql) {
		p.once.Do(func() {
			close(p.reached)
			select {
			case <-p.release:
			case <-ctx.Done():
			}
		})
	}
}

func humanAuthoritySchemaPool(t *testing.T, pool *pgxpool.Pool, pause *humanAuthoritySchemaPause) *pgxpool.Pool {
	t.Helper()
	config := pool.Config()
	config.ConnConfig.Tracer = pause
	cloned, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	return cloned
}

func humanAuthoritySchemaProbe(t *testing.T, ctx context.Context, pool *pgxpool.Pool, statement string, blocked bool) {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SET LOCAL lock_timeout='500ms';SET LOCAL statement_timeout='2s'`); err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, statement)
	if blocked {
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != "55P03" {
			t.Errorf("human authority schema changed while its validated view was in use: %s: %v", statement, err)
		}
	} else if err != nil {
		t.Errorf("human authority schema lock survived its transaction: %v", err)
	}
}

var humanAuthoritySchemaChanges = []string{
	`ALTER POLICY tenant ON public.memberships USING(false)`,
	`ALTER POLICY tenant ON public.roles USING(false)`,
	`ALTER POLICY tenant ON public.settings USING(false)`,
	`ALTER POLICY tenant ON public.ldap_directories USING(false)`,
	`ALTER POLICY tenant ON public.sso_domains USING(false)`,
	`ALTER TABLE public.users ALTER COLUMN recovery_retired SET DEFAULT true`,
	`ALTER TABLE public.organizations ALTER COLUMN name SET DEFAULT 'Synthetic concurrent default'`,
	`ALTER TABLE public.app_config ALTER COLUMN bootstrap_consumed SET DEFAULT true`,
}

func TestHumanAuthoritySchemaSnapshotBlocksConcurrentPolicyDDLAndKeepsOrdinaryWriters(t *testing.T) {
	f, store, boot := newRecoveryHumanSnapshotFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	before, err := store.snapshotHumanGraph(ctx, boot)
	if err != nil {
		t.Fatal(err)
	}
	pause := &humanAuthoritySchemaPause{match: func(s string) bool { return s == humanAuthorityGraphStart }, reached: make(chan struct{}), release: make(chan struct{})}
	pool := humanAuthoritySchemaPool(t, f.admin, pause)
	defer pool.Close()
	store.pool = pool
	var release sync.Once
	defer release.Do(func() { close(pause.release) })
	type result struct {
		graph recoveryHumanGraph
		err   error
	}
	finished := make(chan result, 1)
	go func() { g, e := store.snapshotHumanGraph(ctx, boot); finished <- result{g, e} }()
	select {
	case <-pause.reached:
	case <-ctx.Done():
		t.Fatal("human authority schema snapshot barrier was not reached")
	}
	for _, sql := range humanAuthoritySchemaChanges {
		humanAuthoritySchemaProbe(t, ctx, f.admin, sql, true)
	}
	writer, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(writer)
	if err = boundStorageTransaction(ctx, writer); err != nil {
		t.Fatal(err)
	}
	if _, err = writer.Exec(ctx, `UPDATE public.organizations SET name='Synthetic concurrent name' WHERE id=$1;
 UPDATE public.users SET display_name='Synthetic concurrent principal' WHERE id=$2;
 UPDATE public.settings SET require_mfa=true WHERE organization_id=$1`, pgx.QueryExecModeSimpleProtocol, f.org, f.user); err != nil {
		t.Fatal("schema locks blocked ordinary authority changes", err)
	}
	if err = writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	release.Do(func() { close(pause.release) })
	var first result
	select {
	case first = <-finished:
	case <-ctx.Done():
		t.Fatal("human authority schema snapshot did not resume")
	}
	if first.err != nil {
		t.Fatal(first.err)
	}
	expected, err := encodeRecoveryHumanGraph(before)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := encodeRecoveryHumanGraph(first.graph)
	if err != nil || !bytes.Equal(expected, actual) {
		t.Fatal("schema protection changed the coherent authority view", err)
	}
	for _, sql := range humanAuthoritySchemaChanges {
		humanAuthoritySchemaProbe(t, ctx, f.admin, sql, false)
	}
	after, err := store.snapshotHumanGraph(ctx, boot)
	if err != nil || after.Organizations[0].Name != "Synthetic concurrent name" || !after.Organizations[0].RequireMFA {
		t.Fatal("a later view did not observe ordinary committed changes", err)
	}
	t.Log("HUMAN-SCHEMA snapshot_ddl_blocked=8 ordinary_dml_committed=true repeatable_view=true locks_released=true")
}

func TestHumanAuthoritySchemaRuntimeAdmissionBlocksConcurrentDDLWithoutKeepingPoolLocks(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pause := &humanAuthoritySchemaPause{match: func(s string) bool { return strings.Contains(s, "SELECT count(*)=1 AND bool_and(t.tgtype=23") }, reached: make(chan struct{}), release: make(chan struct{})}
	pool := humanAuthoritySchemaPool(t, f.a.db, pause)
	defer pool.Close()
	var release sync.Once
	defer release.Do(func() { close(pause.release) })
	finished := make(chan error, 1)
	go func() { finished <- requireRuntimeHumanPrincipalNamespace(ctx, pool) }()
	select {
	case <-pause.reached:
	case err := <-finished:
		t.Fatal("human authority schema admission stopped before its barrier", err)
	case <-ctx.Done():
		t.Fatal("human authority schema admission barrier was not reached")
	}
	for _, sql := range humanAuthoritySchemaChanges {
		humanAuthoritySchemaProbe(t, ctx, f.admin, sql, true)
	}
	release.Do(func() { close(pause.release) })
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("human authority schema admission did not resume")
	}
	for _, sql := range humanAuthoritySchemaChanges {
		humanAuthoritySchemaProbe(t, ctx, f.admin, sql, false)
	}
	if err := requireRuntimeHumanPrincipalNamespace(ctx, pool); err != nil {
		t.Fatal("pooled admission did not recover", err)
	}
	t.Log("HUMAN-SCHEMA admission_ddl_blocked=8 readonly_runtime=true locks_released=true")
}

func TestHumanAuthoritySchemaBusyOwnerDDLRefusesBeforeAnyGraphReadAndRetries(t *testing.T) {
	f, store, boot := newRecoveryHumanSnapshotFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pause := &humanAuthoritySchemaPause{}
	pool := humanAuthoritySchemaPool(t, f.admin, pause)
	defer pool.Close()
	store.pool = pool
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `ALTER TABLE public.app_config ALTER COLUMN bootstrap_consumed SET DEFAULT true`); err != nil {
		t.Fatal(err)
	}
	_, err = store.snapshotHumanGraph(ctx, boot)
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "55P03" || pause.graphReads.Load() != 0 {
		t.Errorf("human authority schema contention reached graph data before refusing: reads=%d err=%v", pause.graphReads.Load(), err)
	}
	err = requireRuntimeHumanPrincipalNamespace(ctx, f.a.db)
	if !errors.As(err, &pe) || pe.Code != "55P03" {
		t.Errorf("human authority schema admission accepted an active owner DDL: %v", err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = store.snapshotHumanGraph(ctx, boot); err != nil {
		t.Fatal("human authority schema snapshot retry failed", err)
	}
	if err = requireRuntimeHumanPrincipalNamespace(ctx, f.a.db); err != nil {
		t.Fatal("human authority schema admission retry failed", err)
	}
	t.Log("HUMAN-SCHEMA busy_ddl_refused_before_graph=true admission_refused=true retry=true")
}

func TestHumanAuthoritySchemaSnapshotLocksBeforeItsFirstMVCCRead(t *testing.T) {
	f, store, boot := newRecoveryHumanSnapshotFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	before, err := store.snapshotHumanGraph(ctx, boot)
	if err != nil {
		t.Fatal(err)
	}
	pause := &humanAuthoritySchemaPause{endMatch: func(s string) bool { return strings.Contains(s, "FROM (VALUES('lock_timeout'") }, reached: make(chan struct{}), release: make(chan struct{})}
	pool := humanAuthoritySchemaPool(t, f.admin, pause)
	defer pool.Close()
	store.pool = pool
	var release sync.Once
	defer release.Do(func() { close(pause.release) })
	type result struct {
		graph recoveryHumanGraph
		err   error
	}
	finished := make(chan result, 1)
	go func() { g, e := store.snapshotHumanGraph(ctx, boot); finished <- result{g, e} }()
	select {
	case <-pause.reached:
	case <-ctx.Done():
		t.Fatal("human authority schema first-read barrier was not reached")
	}
	writer, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(writer)
	if err = boundStorageTransaction(ctx, writer); err != nil {
		t.Fatal(err)
	}
	_, err = writer.Exec(ctx, `ALTER POLICY tenant ON public.memberships USING(false)`)
	committed := false
	if err == nil {
		if err = writer.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		committed = true
	} else {
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != "55P03" {
			t.Fatal("unexpected first-read DDL failure", err)
		}
		if err = writer.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	release.Do(func() { close(pause.release) })
	var captured result
	select {
	case captured = <-finished:
	case <-ctx.Done():
		t.Fatal("human authority schema first-read capture did not resume")
	}
	t.Logf("HUMAN-SCHEMA-FIRST-READ ddl_committed=%t snapshot_accepted=%t before_members=%d after_members=%d", committed, captured.err == nil, len(before.Memberships), len(captured.graph.Memberships))
	if committed {
		if _, err = f.admin.Exec(ctx, `ALTER POLICY tenant ON public.memberships USING(current_user<>'milvago_lookup' AND organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)`); err != nil {
			t.Fatal(err)
		}
		t.Errorf("human authority schema changed after the repeatable-read snapshot was established but before relation locks")
	} else {
		if captured.err != nil {
			t.Fatal(captured.err)
		}
		expected, err := encodeRecoveryHumanGraph(before)
		if err != nil {
			t.Fatal(err)
		}
		actual, err := encodeRecoveryHumanGraph(captured.graph)
		if err != nil || !bytes.Equal(expected, actual) {
			t.Fatal("first-read schema locking changed signed authority", err)
		}
	}
	if _, err = store.snapshotHumanGraph(ctx, boot); err != nil {
		t.Fatal("schema was not usable after the first-read test", err)
	}
}
