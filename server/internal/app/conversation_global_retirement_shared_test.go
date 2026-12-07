package app

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestConversationGlobalRetirementSharedStageAllowsOtherDevicePublication(t *testing.T) {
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
	setup := beginConversationRawStateWork(t, p)
	prepareRetirementStage(t, p, setup, day)
	if _, err := setup.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_retirement(organization_id,generation,stream,cursor_set,bucket_start,device_id,source,tool,provider,initial_key)
 VALUES($1,17,0,false,$2,'00000000-0000-0000-0000-000000000000','','','','');
 SELECT public.release_conversation_global_retirement($1,$3)`, pgx.QueryExecModeSimpleProtocol, p.org, day, conversationFoldLease); err != nil {
		t.Fatal(err)
	}
	if err := setup.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var ownerPID int
	if err := p.admin.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&ownerPID); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, fmt.Sprintf(`CREATE FUNCTION milvago_storage.synthetic_stage_live_gate() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
 BEGIN IF pg_backend_pid()<>%d THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(782181302);
 WHILE NOT pg_try_advisory_xact_lock(782181303) LOOP PERFORM pg_sleep(0.005); END LOOP;
 RETURN NULL; END $f$;
 CREATE TRIGGER synthetic_stage_live_gate BEFORE INSERT ON public.readmodel_conversation_raw_stage FOR EACH STATEMENT EXECUTE FUNCTION milvago_storage.synthetic_stage_live_gate()`, ownerPID)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER IF EXISTS synthetic_stage_live_gate ON public.readmodel_conversation_raw_stage; DROP FUNCTION IF EXISTS milvago_storage.synthetic_stage_live_gate()`); err != nil {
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
	if _, err = gate.Exec(ctx, `SELECT pg_advisory_xact_lock(782181303)`); err != nil {
		t.Fatal(err)
	}
	work, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	type outcome struct {
		pass conversationRetirementPass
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
		pass, err := stageConversationGlobalRetirementBatch(work, p.admin, p.org, conversationFoldLease, day, 1)
		finished <- outcome{pass, err}
	}()
	for {
		var entered bool
		if err = gate.QueryRow(work, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND granted AND locktype='advisory' AND objsubid=1 AND classid=0 AND objid=782181302)`, ownerPID).Scan(&entered); err != nil {
			t.Fatal(err)
		}
		if entered {
			break
		}
		select {
		case <-work.Done():
			t.Fatal("preparer did not reach the actual stage mutation")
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
		t.Fatal("bulk staging fenced live ingestion", admitted, err)
	}
	at := time.Now().UTC().Truncate(time.Minute)
	for n, device := range []string{zero.device, p.device} {
		if tag, err := producer.Exec(work, coordinatedSourceFixtureInsert, p.org, device, n+1, at); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("live source admission failed during staging", device, err)
		}
	}
	if err = producer.Commit(work); err != nil {
		t.Fatal(err)
	}
	if pass, err := processConversationGlobalBatch(work, pool, p.org, 64, 0); err != nil || pass.Published != 1 {
		t.Fatal("staging did not isolate only its own device", pass, err)
	}
	if _, err = gate.Exec(work, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	assertGlobalSourceOracle(t, p, gate, 0, nil)
	var pending int
	if err = gate.QueryRow(work, `SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND device_id=$2`, p.org, zero.device).Scan(&pending); err != nil || pending != 1 {
		t.Fatal("busy device lost its unpublished source marker", pending, err)
	}
	if err = gate.Commit(work); err != nil {
		t.Fatal(err)
	}
	result := <-finished
	joined = true
	if result.err != nil || result.pass.Applied != 1 || result.pass.Waiting {
		t.Fatal("shared preparation did not complete its bounded key", result.pass, result.err)
	}
	if pass, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0); err != nil || pass.Published != 1 {
		t.Fatal("busy device did not publish after preparation committed", pass, err)
	}
	prepared := false
	for n := 0; n < 16; n++ {
		pass, err := stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, day, 1)
		if err != nil || pass.Waiting {
			t.Fatal("preparation did not resume after concurrent publication", pass, err)
		}
		if pass.Prepared {
			prepared = true
			break
		}
	}
	if !prepared {
		t.Fatal("preparation did not finish both streams")
	}
	view := beginConversationRawStateWork(t, p)
	for _, fixture := range []*projectionFixture{p, zero} {
		assertGlobalSourceOracle(t, fixture, view, 0, nil)
		assertGlobalSourceOracle(t, fixture, view, 1, &day)
	}
}

func TestConversationGlobalRetirementSharedStageRequiresItsOwnTokenAndPrivateExecution(t *testing.T) {
	p, _ := newConversationGlobalRetirementFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	expect := func(query, code string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, `SAVEPOINT stage_guard`); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Exec(ctx, query, args...)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code {
			t.Fatal("staging guard accepted an invalid ownership proof", code, err)
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT stage_guard; RELEASE SAVEPOINT stage_guard`); err != nil {
			t.Fatal(err)
		}
	}
	expect(`SELECT public.lock_conversation_global_retirement_stage($1,$2)`, "55000", p.org, conversationFoldLease)
	var held bool
	if err = tx.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal(held, err)
	}
	expect(`SELECT public.require_conversation_global_retirement_stage($1,$2)`, "55000", p.org, conversationFoldLease)
	if err = tx.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement_stage($1,$2)`, p.org, conversationFoldLease).Scan(&held); err != nil || !held {
		t.Fatal(held, err)
	}
	expect(`SELECT public.require_conversation_global_retirement_stage($1,$2)`, "55000", p.org, "4c410000-0000-4000-8000-000000000999")
	expect(`SELECT public.lock_conversation_global_retirement_stage($1,$2)`, "42501", "4c410000-0000-4000-8000-000000000999", conversationFoldLease)
	if _, err = tx.Exec(ctx, `SELECT public.require_conversation_global_retirement_stage($1,$2)`, p.org, conversationFoldLease); err != nil {
		t.Fatal(err)
	}
	var private bool
	if err = tx.QueryRow(ctx, `SELECT bool_and(NOT has_function_privilege(r.role,f.signature,'EXECUTE'))
 FROM unnest(ARRAY[$1,'milvago_projector']) r(role) CROSS JOIN unnest(ARRAY[
 'public.lock_conversation_global_retirement_stage(uuid,uuid)',
 'public.require_conversation_global_retirement_stage(uuid,uuid)']) f(signature)`, p.a.config.RuntimeRole).Scan(&private); err != nil || !private {
		t.Fatal("staging coordinators escaped owner-only execution", private, err)
	}
}

func TestConversationGlobalRetirementSharedStageBusyScopesRetryWithoutAdvancing(t *testing.T) {
	for _, scope := range []string{"preparer", "device", "cursor"} {
		t.Run(scope, func(t *testing.T) {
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
			publishAndCertifyRetirementFixture(t, p, pool)
			if pass, err := stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, day, 1); err != nil || pass.Applied != 1 {
				t.Fatal("cannot initialize shared retry fixture", pass, err)
			}
			state := func() string {
				t.Helper()
				var snapshot string
				if err := p.admin.QueryRow(ctx, `SELECT jsonb_build_array(to_jsonb(r),
 (SELECT count(*) FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1),
 (SELECT count(*) FROM public.readmodel_conversation_global_stage WHERE organization_id=$1),
 (SELECT count(*) FROM public.conversation_global_retirement_intent WHERE organization_id=$1))::text
 FROM public.readmodel_conversation_global_retirement r WHERE r.organization_id=$1`, p.org).Scan(&snapshot); err != nil {
					t.Fatal(err)
				}
				return snapshot
			}
			before := state()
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
			if _, err = holder.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
				t.Fatal(err)
			}
			var held bool
			if err = holder.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || !held {
				t.Fatal(held, err)
			}
			switch scope {
			case "preparer":
				if err = holder.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement_stage($1,$2)`, p.org, "4c410000-0000-4000-8000-000000000999").Scan(&held); err != nil || !held {
					t.Fatal(held, err)
				}
			case "device":
				if _, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('milvago.global-conversation/device/'||$1::text||'/'||$2::text,0))`, p.org, p.device); err != nil {
					t.Fatal(err)
				}
			case "cursor":
				if _, err = holder.Exec(ctx, `SELECT 1 FROM public.readmodel_conversation_global_retirement WHERE organization_id=$1 FOR UPDATE`, p.org); err != nil {
					t.Fatal(err)
				}
			}
			work, cancel := context.WithTimeout(ctx, time.Second)
			pass, err := stageConversationGlobalRetirementBatch(work, p.admin, p.org, conversationFoldLease, day, 1)
			cancel()
			if err != nil || !pass.Waiting || pass.Examined != 0 || pass.Applied != 0 {
				t.Fatal("busy scope was not a nonblocking retry", pass, err)
			}
			if after := state(); after != before {
				t.Fatal("busy preparation changed its cursor, models or persistent admission gate")
			}
			if err = holder.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if pass, err = stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, day, 1); err != nil || pass.Waiting || pass.Applied != 1 {
				t.Fatal("released scope did not resume the same prefix", pass, err)
			}
		})
	}
}

func TestConversationGlobalRetirementSharedStageResumesItsCommittedIntent(t *testing.T) {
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
	publishAndCertifyRetirementFixture(t, p, pool)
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
	if pass, err := stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, day, 1); err != nil || pass.Waiting || pass.Applied != 1 {
		t.Fatal("preparation waited behind its own committed intention", pass, err)
	}
	var intents int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.conversation_global_retirement_intent WHERE organization_id=$1`, p.org).Scan(&intents); err != nil || intents != 0 {
		t.Fatal("resumed preparer retained its publication gate", intents, err)
	}
}
