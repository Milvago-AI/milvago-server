package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestRecoveryJournalIntentIndexRepairsActualCanceledBuildAndRestoresSession(t *testing.T) {
	p, store, _, _ := newRecoveryJournalIntentFixture(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := p.admin.Exec(ctx, `DROP INDEX public.recovery_journal_intents_pending`); err != nil {
		t.Fatal(err)
	}
	cfg := p.admin.Config().Copy()
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 1, 0, 0
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `SET lock_timeout='150ms'; SET statement_timeout='5s'; SET search_path=public,pg_catalog; SET application_name='synthetic-journal-index'`); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	holder, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err := holder.Exec(ctx, `LOCK TABLE public.recovery_journal_intents IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if ready, err := prepareRecoveryJournalIntentIndex(ctx, pool, store.instance); err == nil || ready {
		t.Fatal("concurrent index build ignored an operator's tighter lock limit", ready, err)
	}
	rollbackReadmodelWork(holder)
	var invalid bool
	var before, after uint32
	if err := p.admin.QueryRow(ctx, `SELECT NOT indisvalid,indexrelid::oid FROM pg_index
 WHERE indexrelid=to_regclass('public.recovery_journal_intents_pending')`).Scan(&invalid, &before); err != nil || !invalid {
		t.Fatal("interrupted native build did not leave a real invalid index", invalid, err)
	}
	if ready, err := prepareRecoveryJournalIntentIndex(ctx, pool, store.instance); err != nil || !ready {
		t.Fatal("flat index did not repair and resume its actual canceled build", ready, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT indexrelid::oid FROM pg_index
 WHERE indexrelid='public.recovery_journal_intents_pending'::regclass AND indisvalid AND indisready`).Scan(&after); err != nil || after == before {
		t.Fatal("repair retained an invalid index identity", before, after, err)
	}
	var lockLimit, statementLimit, path, application string
	var cleaned bool
	if err := pool.QueryRow(ctx, `SELECT current_setting('lock_timeout'),current_setting('statement_timeout'),current_setting('search_path'),current_setting('application_name'),
 to_regclass('pg_temp.milvago_erasure_index_contract') IS NULL`).Scan(&lockLimit, &statementLimit, &path, &application, &cleaned); err != nil ||
		lockLimit != "150ms" || statementLimit != "5s" || path != "public, pg_catalog" || application != "synthetic-journal-index" || !cleaned {
		t.Fatal("index preparation leaked settings, lease or temporary state", err)
	}
	if ready, err := prepareRecoveryJournalIntentIndex(ctx, pool, store.instance); err != nil || !ready {
		t.Fatal("already-ready index was not resumable", ready, err)
	}
}

func TestRecoveryJournalIntentIndexRefusesRuntimeAndConflictingOperatorIndex(t *testing.T) {
	p, store, _, _ := newRecoveryJournalIntentFixture(t, false)
	ctx := context.Background()
	if ready, err := prepareRecoveryJournalIntentIndex(ctx, p.a.db, store.instance); err == nil || ready {
		t.Fatal("runtime principal prepared a private journal queue index", ready, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP INDEX public.recovery_journal_intents_pending;
 CREATE INDEX recovery_journal_intents_pending ON public.recovery_journal_intents(instance,event_id)`); err != nil {
		t.Fatal(err)
	}
	var before, after uint32
	if err := p.admin.QueryRow(ctx, `SELECT 'public.recovery_journal_intents_pending'::regclass::oid`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if ready, err := prepareRecoveryJournalIntentIndex(ctx, p.admin, store.instance); err == nil || ready {
		t.Fatal("conflicting named operator index was accepted or replaced", ready, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT 'public.recovery_journal_intents_pending'::regclass::oid`).Scan(&after); err != nil || before != after {
		t.Fatal("refused index repair removed an operator object", before, after, err)
	}
}
