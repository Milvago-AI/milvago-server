package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestConversationGlobalSourceReadNowaitAllowsCoordinationButDeclinesPhysicalRoot(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	requestCoordinatedSourceRetirement(t, p)
	retire, err := beginReadmodelWork(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(retire)
	var held bool
	if err = retire.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement($1)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal(held, err)
	}
	reader := func() pgx.Tx {
		t.Helper()
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal(err)
		}
		var days int
		if err = tx.QueryRow(ctx, `SELECT retention_days FROM public.settings WHERE organization_id=$1`, p.org).Scan(&days); err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal(err)
		}
		return tx
	}
	view := reader()
	if err = pinConversationGlobalSourceNowait(ctx, view, p.org); err != nil {
		rollbackReadmodelWork(view)
		t.Fatal("preparation coordinator unnecessarily blocked a source reader", err)
	}
	var roots, leaves int
	if err = view.QueryRow(ctx, `SELECT count(*) FILTER(WHERE l.relation='public.shadow_events'::regclass),
 count(*) FILTER(WHERE l.relation IN(SELECT inhrelid FROM pg_inherits WHERE inhparent='public.shadow_events'::regclass))
 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='relation' AND l.mode='AccessShareLock'`).Scan(&roots, &leaves); err != nil || roots != 1 || leaves != 0 {
		rollbackReadmodelWork(view)
		t.Fatal("authorized read pin opened historical leaves", roots, leaves, err)
	}
	rollbackReadmodelWork(view)
	if err = lockConversationGlobalRetirementSource(ctx, retire); err != nil {
		t.Fatal(err)
	}
	view = reader()
	short, cancel := context.WithTimeout(ctx, time.Second)
	err = pinConversationGlobalSourceNowait(short, view, p.org)
	cancel()
	rollbackReadmodelWork(view)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "55P03" || failure.ConstraintName != "milvago_conversation_retirement" {
		t.Fatal("authorized source reader waited while retaining a parent", err)
	}
	if err = retire.QueryRow(ctx, `SELECT public.release_conversation_global_retirement($1,$2)`, p.org, conversationFoldLease).Scan(&held); err != nil || !held {
		t.Fatal(held, err)
	}
	if err = retire.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	view = reader()
	defer rollbackReadmodelWork(view)
	if err = pinConversationGlobalSourceNowait(ctx, view, p.org); err != nil {
		t.Fatal("source read did not resume after physical fence release", err)
	}
}

func TestConversationGlobalSourceReadHTTPConversationsAndInventoryDeclinePhysicalFence(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	p.a.config.ShadowMetrics = true
	requestCoordinatedSourceRetirement(t, p)
	retire, err := beginReadmodelWork(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(retire)
	var held bool
	if err = retire.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement($1)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal(held, err)
	}
	// Each synchronous HTTP retry can consume part of the holder's idle budget.
	// Fail explicitly if the same retirement transaction expires during a request.
	checkRetirementTransaction := func(request string) {
		t.Helper()
		if _, err := retire.Exec(ctx, `SELECT 1`); err != nil {
			t.Fatalf("retirement transaction ended while handling %s: %v", request, err)
		}
	}
	paths := []string{
		"/api/shadow/conversations", "/api/discovery/inventory", "/api/shadow/events",
		"/api/shadow/events/" + p.event + "?device_id=" + p.device,
		"/api/shadow/conversation?device_id=" + p.device + "&key=event:" + p.event,
		"/api/shadow/cartography", "/api/shadow/export?format=json",
		"/api/shadow/metrics", "/api/shadow/metrics?format=prometheus",
		"/api/overview", "/api/detection/candidates",
	}
	// Preparing and collecting use the private coordinator without removing
	// source. Reads must continue while that coordinator alone is exclusive.
	for _, path := range paths {
		response := p.as("owner", "GET", path, nil)
		checkRetirementTransaction("GET " + path)
		requireHTTP(t, response, 200)
	}
	if err = lockConversationGlobalRetirementSource(ctx, retire); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		response := p.as("owner", "GET", path, nil)
		checkRetirementTransaction("GET " + path)
		requireHTTP(t, response, 503)
		if response.Header().Get("Retry-After") != "2" {
			t.Fatal("physical fence lost bounded retry guidance", path)
		}
	}
	purge := map[string]any{"before": time.Now().UTC()}
	purgePath := "/api/shadow/content/purge"
	viewer := p.as("viewer", "POST", purgePath, purge)
	checkRetirementTransaction("viewer POST " + purgePath)
	requireHTTP(t, viewer, 403)
	blocked := p.as("owner", "POST", purgePath, purge)
	checkRetirementTransaction("owner POST " + purgePath)
	requireHTTP(t, blocked, 503)
	if blocked.Header().Get("Retry-After") != "2" {
		t.Fatal("content purge lost retry guidance")
	}
	if err = retire.QueryRow(ctx, `SELECT public.release_conversation_global_retirement($1,$2)`, p.org, conversationFoldLease).Scan(&held); err != nil || !held {
		t.Fatal(held, err)
	}
	if err = retire.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		requireHTTP(t, p.as("owner", "GET", path, nil), 200)
	}
	requireHTTP(t, p.as("owner", "POST", "/api/shadow/content/purge", purge), 200)
}

func TestConversationGlobalSourceReadPinsOnlyRootBeforeReading(t *testing.T) {
	p := newConversationGlobalPublishFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = pinConversationGlobalSource(ctx, tx, p.org); err != nil {
		t.Fatal(err)
	}
	var roots, leaves int
	if err = tx.QueryRow(ctx, `SELECT count(*) FILTER(WHERE l.relation='public.shadow_events'::regclass),
 count(*) FILTER(WHERE l.relation IN(SELECT inhrelid FROM pg_inherits WHERE inhparent='public.shadow_events'::regclass))
 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='relation' AND l.granted AND l.mode='AccessShareLock'`).Scan(&roots, &leaves); err != nil || roots != 1 || leaves != 0 {
		t.Fatal("read pin opened historical leaves or omitted the root", roots, leaves, err)
	}
}

func TestConversationGlobalSourceReadSerializesActualDetachAndEpochCommit(t *testing.T) {
	for _, ordering := range []string{"reader_first", "writer_after_ddl", "writer_before_ddl"} {
		t.Run(ordering, func(t *testing.T) {
			p := newConversationGlobalPublishFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			day := time.Now().UTC().Truncate(24 * time.Hour).Add(-72 * time.Hour)
			prepareFixtureFactDay(t, p.admin, day)
			seed := beginConversationRawStateWork(t, p)
			seedGlobalSource(t, p, seed, 1, day.Add(8*time.Hour+time.Minute), "prompt", "", "synthetic-read-pin")
			publishGlobalSource(t, p, seed, day.Add(8*time.Hour))
			if _, err := seed.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',$2)`, p.org, day); err != nil {
				t.Fatal(err)
			}
			if err := seed.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			conn, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close(context.Background())
			writer, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(writer)
			if _, err = writer.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
				t.Fatal(err)
			}
			read, err := tenantTx(ctx, p.admin, p.org)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(read)
			detach := func() error {
				if err := lockConversationGlobalRetirementSource(ctx, writer); err != nil {
					return err
				}
				for _, parent := range []string{"shadow_content", "shadow_events"} {
					leaf := pgx.Identifier{"milvago_storage", parent + "_d" + day.Format("20060102")}.Sanitize()
					if _, err := writer.Exec(ctx, `ALTER TABLE `+pgx.Identifier{"public", parent}.Sanitize()+` DETACH PARTITION `+leaf+`; DROP TABLE `+leaf); err != nil {
						return err
					}
				}
				_, err := writer.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='committed' WHERE organization_id=$1`, p.org)
				return err
			}
			observe := func(tx pgx.Tx, wantPhase string, wantFacts int) {
				t.Helper()
				var phase string
				var facts int
				if err := tx.QueryRow(ctx, `SELECT e.phase,(SELECT count(*) FROM public.shadow_events s WHERE s.organization_id=$1 AND s.occurred_at>=$2 AND s.occurred_at<$2+interval '24 hours') FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=$1`, p.org, day).Scan(&phase, &facts); err != nil || phase != wantPhase || facts != wantFacts {
					t.Fatal("epoch and physical source came from different sides of retirement", phase, facts, err)
				}
			}
			waitForLock := func(pid uint32) {
				t.Helper()
				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) {
					var blocked bool
					// The fixture's observer pool is independent of both transactions.
					if err := p.a.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='relation' AND NOT granted)`, pid).Scan(&blocked); err != nil {
						t.Fatal(err)
					}
					if blocked {
						return
					}
					time.Sleep(time.Millisecond)
				}
				t.Fatal("expected root lock waiter was never observed")
			}
			if ordering != "reader_first" {
				if ordering == "writer_before_ddl" {
					err = lockConversationGlobalRetirementSource(ctx, writer)
				} else {
					err = detach()
				}
				if err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				finished := make(chan struct{})
				pid := read.Conn().PgConn().PID()
				go func() { defer close(finished); done <- pinConversationGlobalSource(ctx, read, p.org) }()
				// Always join the goroutine before a transaction cleanup on failure.
				defer func() {
					cancel()
					<-finished
				}()
				waitForLock(pid)
				if ordering == "writer_before_ddl" {
					if err = detach(); err != nil {
						t.Fatal("reader waiting for source blocked retirement's referenced-table DDL", err)
					}
				}
				if err = writer.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				if err = <-done; err != nil {
					t.Fatal(err)
				}
				observe(read, "committed", 0)
			} else {
				if err = pinConversationGlobalSource(ctx, read, p.org); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				finished := make(chan struct{})
				go func() { defer close(finished); done <- detach() }()
				defer func() {
					cancel()
					<-finished
				}()
				waitForLock(conn.PgConn().PID())
				observe(read, "preparing", 1)
				if err = read.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				if err = <-done; err != nil {
					t.Fatal(err)
				}
				if err = writer.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				fresh, err := tenantTx(ctx, p.admin, p.org)
				if err != nil {
					t.Fatal(err)
				}
				defer rollbackReadmodelWork(fresh)
				if err = pinConversationGlobalSource(ctx, fresh, p.org); err != nil {
					t.Fatal(err)
				}
				observe(fresh, "committed", 0)
			}
		})
	}
}

func TestConversationGlobalSourceReadRejectsStaleSnapshotAndForeignScope(t *testing.T) {
	p := newConversationGlobalPublishFixture(t)
	ctx := context.Background()
	if pinConversationGlobalSource(ctx, nil, p.org) == nil {
		t.Fatal("nil transaction accepted")
	}
	for _, isolation := range []pgx.TxIsoLevel{pgx.RepeatableRead, pgx.Serializable} {
		tx, err := p.admin.BeginTx(ctx, pgx.TxOptions{IsoLevel: isolation})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
			t.Fatal(err)
		}
		err = pinConversationGlobalSource(ctx, tx, p.org)
		rollbackReadmodelWork(tx)
		if err == nil {
			t.Fatal("transaction-wide old snapshot accepted", isolation)
		}
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for _, org := range []string{"4c420000-0000-4000-8000-000000000999", "invalid-scope"} {
		if err = pinConversationGlobalSource(ctx, tx, org); err == nil {
			t.Fatal("foreign or malformed organization accepted")
		}
	}
	if _, err = tx.Exec(ctx, `SELECT 1`); err != nil {
		t.Fatal("validation left the caller transaction unusable", err)
	}
	if _, err = tx.Exec(ctx, `SELECT id FROM public.organizations WHERE id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = pinConversationGlobalSource(ctx, tx, p.org); err == nil {
		t.Fatal("source pin accepted pre-existing public relation locks before its root")
	}
}
