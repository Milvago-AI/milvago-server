package app

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A transient PostgreSQL maintenance lock must never let a worker publish
// partial results, discard its durable cursor or fail the job permanently.
func TestHistoricalConversationRuntimeSortLockRecovery(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 1, false)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	q.Filters.Providers = []string{"no-match.invalid"}
	wire, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(79006), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	cfg := p.admin.Config().Copy()
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 1, 0, 0
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	store, err := openHistoricalJobStorage(ctx, pool, nil)
	if err != nil {
		t.Fatal(err)
	}
	worker := &historicalExecutor{store: store, keys: p.a.historicalKeys, role: p.a.config.RuntimeRole}
	worker.families.conversations = true
	if _, worked, err := worker.pass(ctx, ""); err != nil || !worked {
		t.Fatal("initial pass", worked, err)
	}
	job, ok := worker.active[p.org]
	if !ok || job.Scope.Job != id {
		t.Fatal("missing active job")
	}
	// Observe storage through the separate fixture connection. The worker
	// connection only sees tenant data inside its authorized transaction.
	observer, err := p.admin.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Release()
	type snapshot struct {
		checkpoint           int64
		pages                int
		lease, cursor, state string
	}
	read := func() snapshot {
		t.Helper()
		var s snapshot
		if e := observer.QueryRow(ctx, `SELECT checkpoint_index,page_count,coalesce(lease_id::text,''),coalesce(encode(cursor_cipher,'hex'),''),state FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&s.checkpoint, &s.pages, &s.lease, &s.cursor, &s.state); e != nil {
			t.Fatal(e)
		}
		return s
	}
	initial := read()
	if initial.state != "running" || initial.lease != job.Lease || initial.pages != 0 || initial.checkpoint < 1 || initial.cursor == "" {
		t.Fatal("invalid starting checkpoint")
	}
	tx, err := observer.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.historical_conversation_sort_runs IN SHARE MODE NOWAIT`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		_, worked, e := worker.pass(ctx, "")
		var pg *pgconn.PgError
		if worked || !errors.As(e, &pg) || pg.Code != "55P03" || historicalExecutionTerminal(e) {
			t.Fatal("expected transient lock refusal", worked, e)
		}
		if current := read(); current != initial || worker.active[p.org].Lease != job.Lease {
			t.Fatal("worker changed checkpoint under contention")
		}
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 80; i++ {
		if _, worked, err := worker.pass(ctx, ""); err != nil || !worked {
			t.Fatal("recovery", worked, err)
		}
		s := read()
		if s.pages > 1 {
			t.Fatal("unexpected data pages")
		}
		if s.state == "complete" {
			if _, active := worker.active[p.org]; active || s.lease != "" {
				t.Fatal("lease survived completion")
			}
			// The final encrypted footer is internal. It must not be addressable
			// through the owner API or contribute to the public page count.
			if s.pages != 1 {
				t.Fatal("expected one private completion footer", s.pages)
			}
			status := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id, nil, "", nil)
			requireHTTP(t, status, 200)
			var empty struct {
				State string
				Pages int
			}
			if err := json.Unmarshal(status.Body.Bytes(), &empty); err != nil || empty.State != "complete" || empty.Pages != 0 {
				t.Fatal("invalid public completion", err)
			}
			requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil), 404)
			t.Log("two SQLSTATE 55P03 refusals, cursor unchanged, same worker resumed, empty job complete")
			return
		}
		if s.state != "running" || s.lease != initial.lease {
			t.Fatal("unexpected claim change")
		}
	}
	t.Fatal("job did not finish")
}
