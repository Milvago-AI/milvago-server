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

func committedConversationCollectionFixture(t *testing.T) (*projectionFixture, *projectionFixture, *pgxpool.Pool, time.Time) {
	t.Helper()
	p, pool := newConversationGlobalRetirementFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096)
	prepareFixtureFactDay(t, p.admin, day)
	prepareFixtureFactDay(t, p.admin, day.Add(24*time.Hour))
	seed := beginConversationRawStateWork(t, p)
	seedRetirementSource(t, p, seed, day)
	if err := seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	zero := seedGlobalBackfillZeroDevice(t, p, day)
	publishAndCertifyRetirementFixture(t, p, pool)
	prepared := false
	for n := 0; n < 16; n++ {
		pass, err := stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, day, 64)
		if err != nil || pass.Waiting {
			t.Fatal(pass, err)
		}
		if pass.Prepared {
			prepared = true
			break
		}
	}
	if !prepared {
		t.Fatal("collection fixture was not fully prepared")
	}
	for n := 0; n < 8; n++ {
		done, err := commitConversationGlobalFactDay(ctx, p.admin, day, time.Now().UTC().AddDate(0, 0, -1095), conversationFoldLease)
		if err != nil {
			t.Fatal(err)
		}
		if done {
			return p, zero, pool, day
		}
	}
	t.Fatal("collection fixture did not physically remove its source day")
	return nil, nil, nil, time.Time{}
}

func TestConversationGlobalRetirementSharedCollectionAllowsLivePublication(t *testing.T) {
	for _, phase := range []string{"fold", "hours"} {
		t.Run(phase, func(t *testing.T) {
			p, zero, pool, day := committedConversationCollectionFixture(t)
			ctx := context.Background()
			table := "public.readmodel_conversation_raw"
			if phase == "hours" {
				table = "public.readmodel_presence_buckets"
				setup := beginConversationRawStateWork(t, p)
				claimConversationFoldLease(t, p, setup)
				if _, err := setup.Exec(ctx, `SELECT public.fold_conversation_global_stages($1,$2,5000); SELECT public.release_conversation_global_retirement($1,$2)`, pgx.QueryExecModeSimpleProtocol, p.org, conversationFoldLease); err != nil {
					t.Fatal(err)
				}
				if err := setup.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_presence_buckets(organization_id,device_id,bucket_start,retention_days,built_at,valid_until,source_events)
 VALUES($1,$2,$3,1095,clock_timestamp(),clock_timestamp(),0) ON CONFLICT DO NOTHING`, p.org, p.device, day); err != nil {
					t.Fatal(err)
				}
			}
			var ownerPID int
			if err := p.admin.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&ownerPID); err != nil {
				t.Fatal(err)
			}
			if _, err := p.admin.Exec(ctx, fmt.Sprintf(`CREATE FUNCTION milvago_storage.synthetic_collection_live_gate() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
 BEGIN IF pg_backend_pid()<>%d OR pg_trigger_depth()<>1 THEN RETURN OLD; END IF;
 PERFORM pg_advisory_xact_lock(782191302);
 WHILE NOT pg_try_advisory_xact_lock(782191303) LOOP PERFORM pg_sleep(0.005); END LOOP;
 RETURN OLD; END $f$;
 CREATE TRIGGER synthetic_collection_live_gate BEFORE DELETE ON %s FOR EACH ROW EXECUTE FUNCTION milvago_storage.synthetic_collection_live_gate()`, ownerPID, table)); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER IF EXISTS synthetic_collection_live_gate ON `+table+`; DROP FUNCTION IF EXISTS milvago_storage.synthetic_collection_live_gate()`); err != nil {
					t.Error(err)
				}
			})
			conn, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close(context.Background())
			gate, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(gate)
			if _, err = gate.Exec(ctx, `SELECT pg_advisory_xact_lock(782191303)`); err != nil {
				t.Fatal(err)
			}
			work, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			type outcome struct {
				pass conversationRetirementCollection
				err  error
			}
			finished := make(chan outcome, 1)
			joined := false
			defer func() {
				cancel()
				rollbackReadmodelWork(gate)
				if !joined {
					<-finished
				}
			}()
			go func() {
				pass, err := collectConversationGlobalRetirementBatch(work, p.admin, p.org, conversationFoldLease, 64)
				finished <- outcome{pass, err}
			}()
			for {
				var entered bool
				if err = gate.QueryRow(work, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND granted AND locktype='advisory' AND objsubid=1 AND classid=0 AND objid=782191302)`, ownerPID).Scan(&entered); err != nil {
					t.Fatal(err)
				}
				if entered {
					break
				}
				select {
				case <-work.Done():
					t.Fatal("collection did not reach its actual row mutation")
				case <-time.After(5 * time.Millisecond):
				}
			}
			producer, err := tenantTx(work, p.a.db, p.org)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(producer)
			var admitted bool
			if err = producer.QueryRow(work, `SELECT public.try_conversation_global_ingest_scope($1)`, p.org).Scan(&admitted); err != nil || !admitted {
				t.Fatal("bulk collection fenced live ingestion", admitted, err)
			}
			at := time.Now().UTC().Truncate(time.Minute)
			for n, device := range []string{zero.device, p.device} {
				if _, err = producer.Exec(work, coordinatedSourceFixtureInsert, p.org, device, n+1, at); err != nil {
					t.Fatal(err)
				}
			}
			if err = producer.Commit(work); err != nil {
				t.Fatal(err)
			}
			wantPublished := 1
			if phase == "hours" {
				wantPublished = 2
			}
			if pass, err := processConversationGlobalBatch(work, pool, p.org, 64, 0); err != nil || pass.Published != wantPublished {
				t.Fatal("collection blocked unrelated live publication", pass, wantPublished, err)
			}
			if _, err = gate.Exec(work, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
				t.Fatal(err)
			}
			assertGlobalSourceOracle(t, p, gate, 1, &day)
			if err = gate.Commit(work); err != nil {
				t.Fatal(err)
			}
			result := <-finished
			joined = true
			if result.err != nil || result.pass.Waiting || phase == "fold" && result.pass.Folded != 2 {
				t.Fatal("collection did not commit its bounded device or hour pass", result.pass, result.err)
			}
			if phase == "fold" {
				if pass, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0); err != nil || pass.Published != 1 {
					t.Fatal("folded device did not publish its retained marker", pass, err)
				}
			}
			complete := result.pass.Complete
			for n := 0; !complete && n < 24; n++ {
				pass, err := collectConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, 64)
				if err != nil || pass.Waiting {
					t.Fatal("collection did not resume", pass, err)
				}
				complete = pass.Complete
			}
			if !complete {
				t.Fatal("collection did not finish the committed generation")
			}
			view := beginConversationRawStateWork(t, p)
			for _, fixture := range []*projectionFixture{p, zero} {
				assertGlobalSourceOracle(t, fixture, view, 1, nil)
			}
		})
	}
}

func TestConversationGlobalRetirementSharedCollectionResumesItsCommittedIntent(t *testing.T) {
	p, _, _, _ := committedConversationCollectionFixture(t)
	ctx := context.Background()
	request, err := beginReadmodelWork(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(request)
	var held bool
	if err = request.QueryRow(ctx, `SELECT public.request_conversation_global_retirement($1,$2)`, p.org, conversationFoldLease).Scan(&held); err != nil || !held {
		t.Fatal(held, err)
	}
	if err = request.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if pass, err := collectConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, 1); err != nil || pass.Waiting || pass.Folded != 1 {
		t.Fatal("collection did not resume after its own committed gate", pass, err)
	}
	var intents int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.conversation_global_retirement_intent WHERE organization_id=$1`, p.org).Scan(&intents); err != nil || intents != 0 {
		t.Fatal("resumed collector retained its publication gate", intents, err)
	}
}

func TestConversationGlobalRetirementSharedCollectionRefusesInvalidScopesAndGrants(t *testing.T) {
	p, _, _, day := committedConversationCollectionFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	expect := func(query, code string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, `SAVEPOINT fold_guard`); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Exec(ctx, query, args...)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code {
			t.Fatal("scoped folding accepted invalid ownership or input", code, err)
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT fold_guard; RELEASE SAVEPOINT fold_guard`); err != nil {
			t.Fatal(err)
		}
	}
	query := `SELECT public.fold_conversation_global_stages($1,$2,$3,$4)`
	expect(query, "55000", p.org, conversationFoldLease, 1, p.device)
	var held bool
	if err = tx.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal(held, err)
	}
	if _, err = retireReadmodelRangeMode(ctx, tx, p.org, "shadow_events", day, day.Add(24*time.Hour), true, conversationFoldLease, false); err == nil {
		t.Fatal("shared hourly collection accepted a missing staging token")
	}
	// The rejected SQL call aborts this transaction; restore its read-only scope.
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err = beginReadmodelWork(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = tx.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal(held, err)
	}
	if err = tx.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement_stage($1,$2)`, p.org, conversationFoldLease).Scan(&held); err != nil || !held {
		t.Fatal(held, err)
	}
	expect(query, "22023", p.org, conversationFoldLease, 65, p.device)
	expect(query, "22023", p.org, conversationFoldLease, nil, p.device)
	expect(query, "22023", p.org, nil, 1, p.device)
	expect(query, "22023", nil, conversationFoldLease, 1, p.device)
	expect(query, "55000", p.org, conversationFoldLease, 1, nil)
	expect(query, "55000", p.org, "4c410000-0000-4000-8000-000000000999", 1, p.device)
	expect(query, "42501", "4c410000-0000-4000-8000-000000000999", conversationFoldLease, 1, p.device)
	expect(query, "55P03", p.org, conversationFoldLease, 1, "4c410000-0000-4000-8000-000000000999")
	var private bool
	if err = tx.QueryRow(ctx, `SELECT NOT has_function_privilege($1,'public.fold_conversation_global_stages(uuid,uuid,integer,uuid)','EXECUTE')
 AND NOT has_function_privilege('milvago_projector','public.fold_conversation_global_stages(uuid,uuid,integer,uuid)','EXECUTE')`, p.a.config.RuntimeRole).Scan(&private); err != nil || !private {
		t.Fatal("scoped folding is not owner-only", private, err)
	}
	if _, err = tx.Exec(ctx, `SAVEPOINT unknown_fold_grant; GRANT EXECUTE ON FUNCTION public.fold_conversation_global_stages(uuid,uuid,integer,uuid) TO milvago_lookup`); err != nil {
		t.Fatal(err)
	}
	err = initializeConversationGlobalFold(ctx, tx, p.a.config.RuntimeRole, "milvago_projector")
	if err == nil || !strings.Contains(err.Error(), "folding has incompatible privileges") {
		t.Fatal("initializer did not reject the unexpected scoped-fold principal", err)
	}
	if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT unknown_fold_grant; RELEASE SAVEPOINT unknown_fold_grant`); err != nil {
		t.Fatal(err)
	}
}

func TestConversationGlobalRetirementSharedCollectionFinalCheckDeletesNoBulkRoots(t *testing.T) {
	p, _, _, day := committedConversationCollectionFixture(t)
	ctx := context.Background()
	tx := beginConversationRawStateWork(t, p)
	claimConversationFoldLease(t, p, tx)
	if _, err := tx.Exec(ctx, `SELECT public.fold_conversation_global_stages($1,$2,5000);
 INSERT INTO public.readmodel_presence_buckets(organization_id,device_id,bucket_start,retention_days,built_at,valid_until,source_events)
 VALUES($1,$3,$4,1095,clock_timestamp(),clock_timestamp(),0) ON CONFLICT DO NOTHING`, pgx.QueryExecModeSimpleProtocol, p.org, conversationFoldLease, p.device, day); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		t.Helper()
		var rows int
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_presence_buckets WHERE organization_id=$1 AND bucket_start=$2)
 +(SELECT count(*) FROM public.readmodel_conversation_starts WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$2+interval '24 hours')`, p.org, day).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	before := count()
	if before < 1 {
		t.Fatal("empty zero-budget fixture")
	}
	if ready, err := retireReadmodelRangeMode(ctx, tx, p.org, "shadow_events", day, day.Add(24*time.Hour), true, "", true); err != nil || ready {
		t.Fatal("final empty check accepted remaining bulk roots", ready, err)
	}
	if after := count(); after != before {
		t.Fatal("exclusive final check deleted bulk roots", before, after)
	}
}

func TestConversationGlobalRetirementSharedCollectionIdleFailureResumesCommittedCleanup(t *testing.T) {
	p, zero, _, day := committedConversationCollectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION milvago_storage.synthetic_idle_failure() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
 BEGIN RAISE EXCEPTION USING ERRCODE='22000',MESSAGE='synthetic idle failure'; END $f$;
 CREATE TRIGGER synthetic_idle_failure AFTER UPDATE ON public.readmodel_conversation_global_epoch FOR EACH ROW WHEN (NEW.phase='idle') EXECUTE FUNCTION milvago_storage.synthetic_idle_failure()`); err != nil {
		t.Fatal(err)
	}
	drop := `DROP TRIGGER IF EXISTS synthetic_idle_failure ON public.readmodel_conversation_global_epoch; DROP FUNCTION IF EXISTS milvago_storage.synthetic_idle_failure()`
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), drop); err != nil {
			t.Error(err)
		}
	})
	faulted := false
	for n := 0; n < 24; n++ {
		pass, err := collectConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, 64)
		if err != nil {
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != "22000" {
				t.Fatal("unexpected collection failure", err)
			}
			faulted = true
			break
		}
		if pass.Complete || pass.Waiting {
			t.Fatal("idle fault was bypassed or cleanup stalled", pass)
		}
	}
	if !faulted {
		t.Fatal("collection never attempted its idle transition")
	}
	var resumable bool
	if err := p.admin.QueryRow(ctx, `SELECT e.phase='committed'
 AND EXISTS(SELECT 1 FROM public.readmodel_conversation_global_retirement r WHERE r.organization_id=$1 AND r.generation=e.generation AND r.stream=2)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND staged_generation IS NOT NULL)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_global WHERE organization_id=$1 AND staged_generation IS NOT NULL)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_starts WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$2+interval '24 hours')
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_presence_buckets WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$2+interval '24 hours')
 AND NOT EXISTS(SELECT 1 FROM public.conversation_global_retirement_intent WHERE organization_id=$1)
 FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=$1`, p.org, day).Scan(&resumable); err != nil || !resumable {
		t.Fatal("idle failure lost committed cleanup or its durable generation", resumable, err)
	}
	if _, err := p.admin.Exec(ctx, drop); err != nil {
		t.Fatal(err)
	}
	if pass, err := collectConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, 64); err != nil || !pass.Complete || pass.Folded != 0 {
		t.Fatal("idle transition did not resume without refolding", pass, err)
	}
	view := beginConversationRawStateWork(t, p)
	for _, fixture := range []*projectionFixture{p, zero} {
		assertGlobalSourceOracle(t, fixture, view, 0, nil)
	}
}
