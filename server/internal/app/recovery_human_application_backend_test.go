package app

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type humanApplicationCommitBarrier struct {
	reached chan uint32
	resume  chan struct{}
}

func (barrier *humanApplicationCommitBarrier) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "INSERT INTO public.recovery_human_authority_outcomes") {
		select {
		case barrier.reached <- conn.PgConn().PID():
		default:
		}
		select {
		case <-barrier.resume:
		case <-ctx.Done():
		}
	}
	return ctx
}
func (*humanApplicationCommitBarrier) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func TestRecoveryHumanApplicationBackendDeathRollsBackPermitGraphCursorAndOutcome(t *testing.T) {
	f, api := newHumanApplicationFixture(t)
	record, digest, fact := stageHumanApplication(t, f)
	before := humanApplicationState(t, f)
	original := f.base.pool
	barrier := &humanApplicationCommitBarrier{make(chan uint32, 1), make(chan struct{})}
	config := original.Config()
	config.ConnConfig.Tracer = barrier
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	f.base.pool = pool
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	done := make(chan error, 1)
	var release sync.Once
	defer func() {
		cancel()
		release.Do(func() { close(barrier.resume) })
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("application goroutine did not stop")
		}
	}()
	go func() { done <- api.applyHumanAuthority(ctx, f.cursor, record, digest, fact); close(done) }()
	var pid uint32
	select {
	case pid = <-barrier.reached:
	case <-time.After(15 * time.Second):
		t.Fatal("application did not reach the atomic outcome barrier")
	}
	var pending string
	var outcomes int
	if err = f.p.admin.QueryRow(ctx, `SELECT pending_event,(SELECT count(*) FROM public.recovery_human_authority_outcomes) FROM public.recovery_human_authority_state WHERE singleton`).Scan(&pending, &outcomes); err != nil || pending != record.Envelope.EventID || outcomes != 0 {
		t.Fatal("uncommitted decision became externally visible", err)
	}
	writer, err := f.p.a.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = writer.Exec(ctx, `SET LOCAL lock_timeout='100ms'`); err != nil {
		rollbackReadmodelWork(writer)
		t.Fatal(err)
	}
	_, writeErr := writer.Exec(ctx, `UPDATE public.users SET display_name=display_name WHERE id=$1`, f.p.user)
	rollbackReadmodelWork(writer)
	if writeErr == nil {
		t.Fatal("ordinary writer crossed the pending application transaction")
	}
	var killed bool
	if err = f.p.admin.QueryRow(ctx, `SELECT pg_terminate_backend($1)`, pid).Scan(&killed); err != nil || !killed {
		t.Fatal("owned application backend could not be terminated", err)
	}
	release.Do(func() { close(barrier.resume) })
	select {
	case err = <-done:
		if err == nil {
			t.Fatal("dead backend acknowledged application")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dead backend did not return")
	}
	f.base.pool = original
	if humanApplicationState(t, f) != before {
		t.Fatal("backend death retained permit, graph, cursor or outcome changes")
	}
	if err = api.applyHumanAuthority(context.Background(), f.cursor, record, digest, fact); err != nil {
		t.Fatal("same accepted receipt could not resume after backend death", err)
	}
}
