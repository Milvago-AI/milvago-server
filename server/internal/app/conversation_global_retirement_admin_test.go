package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestConversationGlobalRetirementPhysicalCutoverAndPrivacyAdministratorBothFinish(t *testing.T) {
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
		t.Fatal("administrator fixture did not prepare")
	}
	policy, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	privacy, err := p.a.readPrivacy(ctx, policy, p.org)
	rollbackReadmodelWork(policy)
	if err != nil {
		t.Fatal(err)
	}
	privacy.Config.Justification = "Synthetic retirement coordination"
	body, err := json.Marshal(map[string]any{"revision": privacy.Revision, "reason": "Synthetic retirement coordination", "config": privacy.Config})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `CREATE FUNCTION milvago_storage.synthetic_cutover_gate() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
 BEGIN PERFORM pg_advisory_xact_lock(782171301); RETURN NULL; END $f$;
 CREATE TRIGGER synthetic_cutover_gate BEFORE DELETE ON milvago_storage.temporal_statistics FOR EACH STATEMENT EXECUTE FUNCTION milvago_storage.synthetic_cutover_gate()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER IF EXISTS synthetic_cutover_gate ON milvago_storage.temporal_statistics; DROP FUNCTION IF EXISTS milvago_storage.synthetic_cutover_gate()`); err != nil {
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
	if _, err = gate.Exec(ctx, `SELECT pg_advisory_xact_lock(782171301)`); err != nil {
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
	ownerDone := make(chan result, 1)
	apiDone := make(chan *httptest.ResponseRecorder, 1)
	ownerJoined, apiStarted, apiJoined := false, false, false
	defer func() {
		cancel()
		rollbackReadmodelWork(gate)
		if !ownerJoined {
			<-ownerDone
		}
		if apiStarted && !apiJoined {
			<-apiDone
		}
	}()
	go func() {
		done, err := commitConversationGlobalFactDay(work, p.admin, day, time.Now().UTC().AddDate(0, 0, -1095), conversationFoldLease)
		ownerDone <- result{done, err}
	}()
	waitFor := func(query string, args ...any) {
		t.Helper()
		for {
			var waiting bool
			if err := gate.QueryRow(work, query, args...).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				return
			}
			select {
			case <-work.Done():
				t.Fatal("fixture never reached its ordered lock gate")
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	waitFor(`SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND NOT granted)`, ownerPID)
	apiStarted = true
	go func() {
		request := httptest.NewRequest("PUT", "/api/privacy", bytes.NewReader(body)).WithContext(work)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", p.a.config.AppURL)
		request.Header.Set("X-CSRF-Token", p.csrfs["owner"])
		request.AddCookie(p.sessions["owner"])
		response := httptest.NewRecorder()
		p.a.Handler().ServeHTTP(response, request)
		apiDone <- response
	}()
	waitFor(`SELECT EXISTS(SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING(pid)
 WHERE NOT l.granted AND a.usename IN ('milvago_runtime','milvago_lookup') AND l.locktype IN ('relation','advisory'))`)
	if err = gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	finished := <-ownerDone
	ownerJoined = true
	response := <-apiDone
	apiJoined = true
	if finished.err != nil || !finished.done {
		t.Fatal("administrator and physical retirement inverted their locks", finished.done, finished.err)
	}
	requireHTTP(t, response, 200)
}

func TestConversationGlobalRetirementPhysicalCutoverDeclinesReaderBornBeforeNamespace(t *testing.T) {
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
		t.Fatal("reader fixture did not prepare")
	}
	reader, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(reader)
	if _, err = reader.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -1095)
	if done, err := commitConversationGlobalFactDay(ctx, p.admin, day, cutoff, conversationFoldLease); err != nil || done {
		t.Fatal("cutover waited for a pre-namespace source reader", done, err)
	}
	var present bool
	var phase string
	var intents int
	if err = p.admin.QueryRow(ctx, `SELECT phase,to_regclass($2) IS NOT NULL,
 (SELECT count(*) FROM public.conversation_global_retirement_intent WHERE organization_id=$1)
 FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1`, p.org, "milvago_storage.shadow_events_d"+day.Format("20060102")).Scan(&phase, &present, &intents); err != nil || phase != "preparing" || !present || intents != 0 {
		t.Fatal("declined namespace changed source/epoch or retained an intent", phase, present, intents, err)
	}
	rollbackReadmodelWork(reader)
	if done, err := commitConversationGlobalFactDay(ctx, p.admin, day, cutoff, conversationFoldLease); err != nil || !done {
		t.Fatal("cutover did not resume after old reader finished", done, err)
	}
}
