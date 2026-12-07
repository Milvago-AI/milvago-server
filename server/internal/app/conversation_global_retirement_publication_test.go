package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestConversationGlobalRetirementReferencePurgeAllowsLiveSourcePublication(t *testing.T) {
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
	prepared := false
	for n := 0; n < 8; n++ {
		pass, err := stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, day, 64)
		if err != nil {
			t.Fatal(err)
		}
		if pass.Prepared {
			prepared = true
			break
		}
	}
	if !prepared {
		t.Fatal("publication fixture did not prepare")
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}');
 INSERT INTO public.dlp_decisions(organization_id,id,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 VALUES($1,gen_random_uuid(),'browser',repeat('a',64),$2,'d7820000-0000-4000-8000-000000000001','observe','unknown','[]',now()+interval '1 day')`, pgx.QueryExecModeSimpleProtocol, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION milvago_storage.synthetic_reference_live_gate() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
 BEGIN IF pg_trigger_depth()<>1 THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(782171302);
 WHILE NOT pg_try_advisory_xact_lock(782171303) LOOP PERFORM pg_sleep(0.005); END LOOP;
 RETURN NULL; END $f$;
 CREATE TRIGGER synthetic_reference_live_gate BEFORE DELETE ON public.dlp_event_links FOR EACH STATEMENT EXECUTE FUNCTION milvago_storage.synthetic_reference_live_gate()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER IF EXISTS synthetic_reference_live_gate ON public.dlp_event_links; DROP FUNCTION IF EXISTS milvago_storage.synthetic_reference_live_gate()`); err != nil {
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
	if _, err = gate.Exec(ctx, `SELECT pg_advisory_xact_lock(782171303)`); err != nil {
		t.Fatal(err)
	}
	var ownerPID int
	if err = p.admin.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&ownerPID); err != nil {
		t.Fatal(err)
	}
	work, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	type result struct {
		done bool
		err  error
	}
	finished := make(chan result, 1)
	joined := false
	defer func() {
		cancel()
		rollbackReadmodelWork(gate)
		if !joined {
			<-finished
		}
	}()
	go func() {
		done, err := commitConversationGlobalFactDay(work, p.admin, day, time.Now().UTC().AddDate(0, 0, -1095), conversationFoldLease)
		finished <- result{done, err}
	}()
	for {
		var entered bool
		if err = gate.QueryRow(work, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND granted AND locktype='advisory' AND objsubid=1 AND classid=0 AND objid=782171302)`, ownerPID).Scan(&entered); err != nil {
			t.Fatal(err)
		}
		if entered {
			break
		}
		select {
		case <-work.Done():
			t.Fatal("reference purge did not reach its live-publication gate")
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
		t.Fatal("preparatory reference cascade gated live ingestion", admitted, err)
	}
	at := time.Now().UTC().Truncate(time.Minute)
	if tag, err := producer.Exec(work, coordinatedSourceFixtureInsert, p.org, p.device, 1, at); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("live source did not enter during reference purge", err)
	}
	if err = producer.Commit(work); err != nil {
		t.Fatal(err)
	}
	if pass, err := processConversationGlobalBatch(work, pool, p.org, 64, 0); err != nil || pass.Published != 1 {
		t.Fatal("reference purge blocked the restricted live publisher", pass, err)
	}
	if _, err = gate.Exec(work, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	assertGlobalSourceOracle(t, p, gate, 0, nil)
	assertGlobalSourceOracle(t, p, gate, 1, &day)
	if err = gate.Commit(work); err != nil {
		t.Fatal(err)
	}
	pass := <-finished
	joined = true
	if pass.err != nil || pass.done {
		t.Fatal("reference-only pass changed physical source or failed its audit", pass.done, pass.err)
	}
	var source bool
	var links, intents int
	if err = p.admin.QueryRow(ctx, `SELECT to_regclass($2) IS NOT NULL,(SELECT count(*) FROM public.dlp_event_links WHERE organization_id=$1),
 (SELECT count(*) FROM public.conversation_global_retirement_intent WHERE organization_id=$1)`, p.org, "milvago_storage.shadow_events_d"+day.Format("20060102")).Scan(&source, &links, &intents); err != nil || !source || links != 0 || intents != 0 {
		t.Fatal("reference-only pass lost source, a reference or its admission state", source, links, intents, err)
	}
}
