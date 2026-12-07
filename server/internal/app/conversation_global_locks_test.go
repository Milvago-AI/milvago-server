package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newConversationGlobalLockFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newConversationDirectoryFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationGlobalLocks(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := p.admin.Exec(cleanup, `DROP FUNCTION IF EXISTS public.try_conversation_global_devices(uuid,uuid[],integer),public.try_conversation_global_scope(uuid,boolean),public.conversation_global_locks_held(uuid,uuid[]),public.lock_conversation_global_retirement(uuid),public.request_conversation_global_retirement(uuid,uuid),public.release_conversation_global_retirement(uuid,uuid); DROP TABLE IF EXISTS public.conversation_global_retirement_intent`); err != nil {
			t.Error("global lock fixture cleanup failed", err)
		}
	})
	return p, pool
}

func TestConversationGlobalLocksNativeAndRestrictedCallersAgree(t *testing.T) {
	p, projector := newConversationGlobalLockFixture(t)
	for _, caller := range []struct {
		name   string
		pool   *pgxpool.Pool
		native bool
	}{{"migration owner", p.admin, true}, {"projector", projector, false}} {
		t.Run(caller.name, func(t *testing.T) {
			ctx := t.Context()
			tx, err := tenantTx(ctx, caller.pool, p.org)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			var native, invoker bool
			if err := tx.QueryRow(ctx, `SELECT has_function_privilege(
 'pg_catalog.milvago_advisory_lock_held(bigint,boolean)','EXECUTE'),NOT prosecdef
 FROM pg_proc WHERE oid='public.conversation_global_locks_held(uuid,uuid[])'::regprocedure`).Scan(&native, &invoker); err != nil ||
				native != caller.native || !invoker {
				t.Fatal("global lock verification changed its privilege boundary", native, invoker, err)
			}
			check := func(devices []string, want bool) {
				t.Helper()
				var held bool
				if err := tx.QueryRow(ctx, `SELECT public.conversation_global_locks_held($1,$2)`, p.org, devices).Scan(&held); err != nil || held != want {
					t.Fatalf("global lock verification wanted %v, found %v: %v", want, held, err)
				}
			}
			devices := []string{p.device}
			check([]string{}, false)
			var orgPinned bool
			if err := tx.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&orgPinned); err != nil || !orgPinned {
				t.Fatal("could not pin the test organization", err)
			}
			check([]string{}, true)
			check(devices, false)
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(
 hashtextextended('milvago.global-conversation/device/'||$1::uuid::text||'/'||$2::uuid::text,0))`, p.org, p.device); err != nil {
				t.Fatal(err)
			}
			check(devices, false)
			if _, err := tx.Exec(ctx, "SAVEPOINT exclusive_device"); err != nil {
				t.Fatal(err)
			}
			var pinned int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.try_conversation_global_devices($1,$2,1)`, p.org, devices).Scan(&pinned); err != nil || pinned != 1 {
				t.Fatal("could not pin the test device exclusively", pinned, err)
			}
			check(devices, true)
			if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT exclusive_device"); err != nil {
				t.Fatal(err)
			}
			check(devices, false)
		})
	}
}

func TestConversationGlobalLocksLeaveIndependentCandidateScopesForAnotherWorker(t *testing.T) {
	p, pool := newConversationGlobalLockFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	left, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(left)
	right, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(right)
	devices := make([]string, 128)
	for n := range devices {
		devices[n] = fmt.Sprintf("4c410000-0000-4000-8000-%012d", n)
	}
	claim := func(tx pgx.Tx) []string {
		t.Helper()
		var scoped bool
		if err := tx.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&scoped); err != nil || !scoped {
			t.Fatal("independent publishers did not share their parent coordinator", scoped, err)
		}
		rows, err := tx.Query(ctx, `SELECT id::text FROM public.try_conversation_global_devices($1,$2::uuid[],64) d(id)`, p.org, devices)
		if err != nil {
			t.Fatal(err)
		}
		claimed, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil || len(claimed) != 64 {
			t.Fatal("a publisher monopolized the unused candidate suffix", len(claimed), err)
		}
		return claimed
	}
	a, b := claim(left), claim(right)
	for n := range 64 {
		if a[n] != devices[n] || b[n] != devices[n+64] {
			t.Fatal("coordinator claims changed sorted prefix fairness", n)
		}
	}
	var held bool
	if err = left.QueryRow(ctx, `SELECT public.conversation_global_locks_held($1,$2::uuid[])`, p.org, a).Scan(&held); err != nil || !held {
		t.Fatal("publisher cannot prove its own scope locks", held, err)
	}
	if err = right.QueryRow(ctx, `SELECT public.conversation_global_locks_held($1,$2::uuid[])`, p.org, a).Scan(&held); err != nil || held {
		t.Fatal("publisher mistook another backend's device locks for its own", held, err)
	}
	retire, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(retire)
	if err = retire.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,true)`, p.org).Scan(&held); err != nil || held {
		t.Fatal("retirement overlapped a live publisher", held, err)
	}
	if err = left.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err = right.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err = retire.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,true)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal("transaction rollback retained the publication coordinator", held, err)
	}
	if err = retire.QueryRow(ctx, `SELECT public.conversation_global_locks_held($1,ARRAY[]::uuid[])`, p.org).Scan(&held); err != nil || !held {
		t.Fatal("exclusive retirement ownership was not recognized", held, err)
	}
}

func TestConversationGlobalLocksKeepNativeDevicePinsCompatibleWithIngestion(t *testing.T) {
	p, pool := newConversationGlobalLockFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	publisher, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(publisher)
	var held bool
	if err = publisher.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal(err)
	}
	var locked string
	if err = publisher.QueryRow(ctx, `SELECT id::text FROM public.readmodel_lock_devices($1,ARRAY[$2::uuid],true) d(id)`, p.org, p.device).Scan(&locked); err != nil || locked != p.device {
		t.Fatal("native publication device pin failed", err)
	}
	if err = publisher.QueryRow(ctx, `SELECT id::text FROM public.try_conversation_global_devices($1,ARRAY[$2::uuid],1) d(id)`, p.org, p.device).Scan(&locked); err != nil || locked != p.device {
		t.Fatal("device coordinator failed", err)
	}
	ingest, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(ingest)
	if err = ingest.QueryRow(ctx, `SELECT id::text FROM devices WHERE organization_id=$1 AND id=$2 FOR NO KEY UPDATE NOWAIT`, p.org, p.device).Scan(&locked); err != nil || locked != p.device {
		t.Fatal("global publication strengthened device pins and blocked ingestion", err)
	}
}

func TestConversationGlobalLocksRejectMalformedScopesAndRuntimeAccess(t *testing.T) {
	p, pool := newConversationGlobalLockFixture(t)
	ctx := context.Background()
	for _, attempt := range []struct {
		pool        *pgxpool.Pool
		query, code string
	}{
		{p.a.db, `SELECT public.try_conversation_global_scope($1,false)`, "42501"},
		{p.a.db, `SELECT public.conversation_global_locks_held($1,ARRAY[$2::uuid])`, "42501"},
		{p.a.db, `SELECT * FROM public.try_conversation_global_devices($1,ARRAY[$2::uuid],1)`, "42501"},
		{p.a.db, `SELECT public.lock_conversation_global_retirement($1)`, "42501"},
		{pool, `SELECT public.lock_conversation_global_retirement($1)`, "42501"},
		{pool, `SELECT public.request_conversation_global_retirement($1,$2::uuid)`, "42501"},
		{pool, `SELECT public.release_conversation_global_retirement($1,$2::uuid)`, "42501"},
		{p.a.db, `SELECT lease_until FROM public.conversation_global_retirement_intent WHERE organization_id=$1`, "42501"},
		{pool, `UPDATE public.conversation_global_retirement_intent SET lease_until=clock_timestamp() WHERE organization_id=$1`, "42501"},
		{pool, `SELECT public.try_conversation_global_scope('4c410000-0000-4000-8000-000000000999',false) WHERE $1::uuid IS NOT NULL`, "42501"},
		{pool, `SELECT * FROM public.try_conversation_global_devices($1,ARRAY[$2::uuid],1)`, "55000"},
		{pool, `SELECT * FROM public.try_conversation_global_devices($1,ARRAY[$2::uuid,$2::uuid],1)`, "22023"},
		{pool, `SELECT * FROM public.try_conversation_global_devices($1,ARRAY[$2::uuid,NULL],1)`, "22023"},
		{pool, `SELECT * FROM public.try_conversation_global_devices($1,array_fill($2::uuid,ARRAY[1],ARRAY[0]),1)`, "22023"},
		{pool, `SELECT * FROM public.try_conversation_global_devices($1,array_fill($2::uuid,ARRAY[1,1]),1)`, "22023"},
		{pool, `SELECT * FROM public.try_conversation_global_devices($1,array_fill($2::uuid,ARRAY[129]),1)`, "22023"},
		{pool, `SELECT * FROM public.try_conversation_global_devices($1,ARRAY[$2::uuid],65)`, "22023"},
		{pool, `SELECT * FROM public.try_conversation_global_devices($1,ARRAY[$2::uuid],0)`, "22023"},
	} {
		tx, err := tenantTx(ctx, attempt.pool, p.org)
		if err != nil {
			t.Fatal(err)
		}
		args := []any{p.org}
		if strings.Contains(attempt.query, "$2") {
			args = append(args, p.device)
		}
		_, err = tx.Exec(ctx, attempt.query, args...)
		rollbackReadmodelWork(tx)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != attempt.code {
			t.Fatal("global coordinator accepted malformed or excessive authority", attempt.code, err)
		}
	}
}

func TestConversationGlobalLocksIntentSurvivesLongPublisherAndBoundedWaitFailure(t *testing.T) {
	p, pool := newConversationGlobalLockFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	left, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(left)
	right, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(right)
	var held bool
	if err = left.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal(err)
	}
	const token = "4c410000-0000-4000-8000-000000000111"
	const other = "4c410000-0000-4000-8000-000000000222"
	request, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if err = request.QueryRow(ctx, `SELECT public.request_conversation_global_retirement($1,$2)`, p.org, token).Scan(&held); err != nil || !held {
		rollbackReadmodelWork(request)
		t.Fatal("retirement intent request failed", held, err)
	}
	if err = request.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	retire, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(retire)
	if err = retire.QueryRow(ctx, `SELECT public.request_conversation_global_retirement($1,$2)`, p.org, other).Scan(&held); err != nil || held {
		t.Fatal("another lease replaced the active retirement owner", held, err)
	}
	if err = retire.QueryRow(ctx, `SELECT public.release_conversation_global_retirement($1,$2)`, p.org, other).Scan(&held); err != nil || held {
		t.Fatal("wrong lease cancelled retirement intent", held, err)
	}
	if err = retire.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement($1)`, p.org).Scan(&held); err != nil || held {
		t.Fatal("long publisher did not force a bounded exclusive conflict", held, err)
	}
	for n := 0; n < 32; n++ {
		if err = right.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || held {
			t.Fatal("new publisher bypassed committed intent after the waiter timed out", n, held, err)
		}
	}
	if err = left.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err = retire.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement($1)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal("intent did not let long publisher drain before retirement retry", held, err)
	}
	if err = retire.QueryRow(ctx, `SELECT public.release_conversation_global_retirement($1,$2)`, p.org, token).Scan(&held); err != nil || !held {
		t.Fatal("retirement owner could not release its intent", held, err)
	}
	if err = retire.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = right.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal("finished retirement kept publication gated", held, err)
	}
	if err = right.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// Simulate only the lease's passage of database time, without a 30s sleep.
	expire, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(expire)
	if err = expire.QueryRow(ctx, `SELECT public.request_conversation_global_retirement($1,$2)`, p.org, token).Scan(&held); err != nil || !held {
		t.Fatal(err)
	}
	if _, err = expire.Exec(ctx, `UPDATE public.conversation_global_retirement_intent SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = expire.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	resumed, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(resumed)
	if err = resumed.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal("abandoned expired lease froze publication", held, err)
	}
	t.Log("retirement_intent bounded_conflict=true fresh_attempts_after_timeout=32 bypasses=0 retry_acquired=true expired_lease_resumes=true")
}

func TestConversationGlobalLocksIntentRepairsKnownWritesAndRefusesUnexpectedAccess(t *testing.T) {
	p, _ := newConversationGlobalLockFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `GRANT UPDATE(lease_until) ON public.conversation_global_retirement_intent TO milvago_projector; GRANT SELECT ON public.conversation_global_retirement_intent TO `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationGlobalLocks(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("known accidental intent grants did not converge", err)
	}
	if _, err = tx.Exec(ctx, `GRANT SELECT ON public.conversation_global_retirement_intent TO pg_read_all_stats`); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationGlobalLocks(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("intent initializer certified unrelated read authority")
	}
}

func TestConversationGlobalLocksQueuedRetirementPreventsFreshPublishersOvertaking(t *testing.T) {
	p, pool := newConversationGlobalLockFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	left, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(left)
	right, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(right)
	var held bool
	if err = left.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal("initial publisher did not hold its coordinator", held, err)
	}
	conn, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	retire, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(retire)
	if _, err = retire.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err = retire.Exec(ctx, `SET LOCAL lock_timeout='1500ms'`); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		held bool
		err  error
	}
	done := make(chan outcome, 1)
	retirePID := conn.PgConn().PID()
	go func() {
		var acquired bool
		err := retire.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement($1)`, p.org).Scan(&acquired)
		done <- outcome{acquired, err}
	}()
	joined := false
	defer func() {
		if !joined {
			cancel()
			rollbackReadmodelWork(left)
			<-done
		}
	}()
	waiting := false
	for !waiting {
		if err = p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks WHERE pid=$1 AND locktype='advisory' AND mode='ExclusiveLock' AND NOT granted)`, retirePID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if !waiting {
			select {
			case early := <-done:
				joined = true
				t.Fatal("retirement never queued", early.held, early.err)
			case <-ctx.Done():
				t.Fatal("retirement did not reach lock manager")
			case <-time.After(time.Millisecond):
			}
		}
	}
	for n := 0; n < 32; n++ {
		if err = right.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || held {
			t.Fatal("fresh shared publisher overtook queued retirement", n, held, err)
		}
	}
	if err = left.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	result := <-done
	joined = true
	if result.err != nil || !result.held {
		t.Fatal("retirement failed to acquire after draining existing publisher", result.held, result.err)
	}
	if err = right.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || held {
		t.Fatal("publisher overlapped exclusive retirement", held, err)
	}
	var restored string
	if err = retire.QueryRow(ctx, `SHOW lock_timeout`).Scan(&restored); err != nil || restored != "1500ms" {
		t.Fatal("retirement changed caller timeout after success", restored, err)
	}
	if err = retire.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err = right.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal("retirement rollback did not release publisher coordinator", held, err)
	}
	t.Log("queued_retirement fresh_shared_attempts=32 overtakes=0 exclusive_acquired=true")
}

func TestConversationGlobalLocksRetirementPreservesStricterTimeoutAndTransaction(t *testing.T) {
	p, pool := newConversationGlobalLockFixture(t)
	ctx := context.Background()
	publisher, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(publisher)
	var held bool
	if err = publisher.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal(err)
	}
	retire, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(retire)
	if _, err = retire.Exec(ctx, `SET LOCAL lock_timeout='20ms'`); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err = retire.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement($1)`, p.org).Scan(&held); err != nil || held {
		t.Fatal("bounded lock conflict aborted caller transaction", held, err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("stricter retirement lock timeout was relaxed")
	}
	var restored string
	if err = retire.QueryRow(ctx, `SHOW lock_timeout`).Scan(&restored); err != nil || restored != "20ms" {
		t.Fatal("stricter timeout changed after conflict", restored, err)
	}
	if _, err = retire.Exec(ctx, `SET LOCAL lock_timeout='0'`); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	if err = retire.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement($1)`, p.org).Scan(&held); err != nil || held {
		t.Fatal("unlimited caller did not return bounded conflict", held, err)
	}
	if time.Since(start) > 1500*time.Millisecond {
		t.Fatal("retirement failed its bounded-wait contract")
	}
	if err = retire.QueryRow(ctx, `SHOW lock_timeout`).Scan(&restored); err != nil || restored != "0" {
		t.Fatal("unlimited timeout was not restored", restored, err)
	}
	if err = publisher.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err = retire.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement($1)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal("caller could not retry after a bounded conflict", held, err)
	}
}
