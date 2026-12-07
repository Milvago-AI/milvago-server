package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const coordinatedSourceFixtureInsert = `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector,correlation_id,conversation_id)
 VALUES($1,$2,('d7900000-0000-4000-8000-'||lpad($3::integer::text,12,'0'))::uuid,$4,'prompt','chatgpt.com','browser','chrome','observed',1,1,'unknown','conversation','synthetic-producer-shared','')`

func TestConversationGlobalProducerFactPurgeChecksScopeBeforeSourceRootLocks(t *testing.T) {
	p, pool := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).AddDate(0, 0, -40)
	prepareFixtureFactDay(t, p.admin, at)
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-purge-scope", "")
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=30 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_content(event_occurred_at,organization_id,device_id,event_id,encrypted,expires_at)
 VALUES($1,$2,$3,'d7820000-0000-4000-8000-000000000001','\x0102',clock_timestamp()-interval '1 day')`, at.Add(time.Minute), p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if _, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0); err != nil {
		t.Fatal(err)
	}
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
	if err = lockConversationGlobalRetirementSource(ctx, retire); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"shadow_content", "shadow_events"} {
		short, cancel := context.WithTimeout(ctx, time.Second)
		removed, err := p.a.purgeFactBatch(short, p.org, table)
		cancel()
		var failure *pgconn.PgError
		if removed != 0 || !errors.As(err, &failure) || failure.Code != "55P03" || failure.ConstraintName != "milvago_conversation_retirement" {
			t.Fatal("fact purge waited for a fenced source root instead of declining early", table, removed, err)
		}
	}
	if err = retire.QueryRow(ctx, `SELECT public.release_conversation_global_retirement($1,$2)`, p.org, conversationFoldLease).Scan(&held); err != nil || !held {
		t.Fatal(held, err)
	}
	if err = retire.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"shadow_content", "shadow_events"} {
		if removed, err := p.a.purgeFactBatch(ctx, p.org, table); err != nil || removed != 1 {
			t.Fatal("fact purge did not resume after retirement gate release", table, removed, err)
		}
	}
	if _, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0); err != nil {
		t.Fatal(err)
	}
	assertConversationWorkerSource(t, p)
}

func TestConversationGlobalProducerBackgroundReadersCheckScopeBeforeSourceRootLocks(t *testing.T) {
	p, pool := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=30 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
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
	if err = lockConversationGlobalRetirementSource(ctx, retire); err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		name string
		run  func(context.Context) error
	}{
		{"inventory_snapshot", func(ctx context.Context) error {
			_, err := refreshCurrentPresenceSnapshot(ctx, pool, p.org)
			return err
		}},
		{"subject_expiry", func(ctx context.Context) error { _, err := p.a.purgeAuxiliaryBatch(ctx, p.org, "subjects"); return err }},
		{"identity_expiry", func(ctx context.Context) error { _, err := p.a.purgeIdentityLinkBatch(ctx, p.org); return err }},
		{"aggregate_report", func(ctx context.Context) error { _, err := p.a.buildAggregateReportBatch(ctx, p.org); return err }},
	}
	for _, check := range checks {
		short, cancel := context.WithTimeout(ctx, time.Second)
		err := check.run(short)
		cancel()
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "55P03" || failure.ConstraintName != "milvago_conversation_retirement" {
			t.Fatal("background reader waited for a fenced source root", check.name, err)
		}
	}
	if err = retire.QueryRow(ctx, `SELECT public.release_conversation_global_retirement($1,$2)`, p.org, conversationFoldLease).Scan(&held); err != nil || !held {
		t.Fatal(held, err)
	}
	if err = retire.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for _, check := range checks {
		if err := check.run(ctx); err != nil {
			t.Fatal("background reader failed after gate release", check.name, err)
		}
	}
}

func beginCoordinatedSourceFixture(t *testing.T, p *projectionFixture) pgx.Tx {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rollbackReadmodelWork(tx) })
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = boundStorageTransaction(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
		t.Fatal(err)
	}
	return tx
}

func requestCoordinatedSourceRetirement(t *testing.T, p *projectionFixture) {
	t.Helper()
	ctx := context.Background()
	tx, err := beginReadmodelWork(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var held bool
	if err = tx.QueryRow(ctx, `SELECT public.request_conversation_global_retirement($1,$2)`, p.org, conversationFoldLease).Scan(&held); err != nil || !held {
		t.Fatal(held, err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestConversationGlobalProducerFreshWriteNeverWaitsForRetirementWhileHoldingSourceRoot(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-24 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	producer := beginCoordinatedSourceFixture(t, p)
	if _, err := producer.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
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
	_, err = producer.Exec(ctx, coordinatedSourceFixtureInsert, p.org, p.device, 1, at.Add(time.Minute))
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "55P03" || failure.ConstraintName != "milvago_conversation_retirement" || failure.Message != "conversation source retirement is pending" {
		t.Fatal("fresh producer bypassed retirement or waited in the opposite root/scope order", err)
	}
	if err = producer.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err = lockConversationGlobalRetirementSource(ctx, retire); err != nil {
		t.Fatal("retiring writer could not drain the declined source transaction", err)
	}
	var facts, work int
	if err = retire.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND id IN ('d7900000-0000-4000-8000-000000000001','d7900000-0000-4000-8000-000000000002')),
 (SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1)`, p.org).Scan(&facts, &work); err != nil || facts != 0 || work != 0 {
		t.Fatal("declined source write retained a fact or marker", facts, work, err)
	}
}

func TestConversationGlobalProducerHTTPDeclinesWithoutAcknowledgementAndRetriesSameBatch(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	credential := randomToken()
	var device string
	if err := p.admin.QueryRow(ctx, `INSERT INTO public.devices(organization_id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,'Synthetic coordinated device','test','test','approved') RETURNING id`, p.org, hash(credential)).Scan(&device); err != nil {
		t.Fatal(err)
	}
	config := defaultShadowConfig()
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `INSERT INTO public.shadow_settings(organization_id,configuration) VALUES($1,$2)
 ON CONFLICT(organization_id) DO UPDATE SET configuration=excluded.configuration,revision=nextval('shadow_revision')`, p.org, raw); err != nil {
		t.Fatal(err)
	}
	policy, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	effective, err := p.a.effectiveShadow(ctx, policy, p.org, device)
	rollbackReadmodelWork(policy)
	if err != nil {
		t.Fatal(err)
	}
	var revision int64
	if err = p.admin.QueryRow(ctx, `SELECT max(revision) FROM public.detection_catalogs`).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour + 8*time.Minute)
	events := []V2Event{
		{ID: "d7910000-0000-4000-8000-000000000001", OccurredAt: at, Kind: "prompt", Provider: "chatgpt.com", Source: "browser", Tool: "chrome", Action: "observed", Characters: 1, Labels: []string{}, Detector: "network", PolicyRevision: effective.Revision, CatalogRevision: &revision},
		{ID: "d7910000-0000-4000-8000-000000000002", OccurredAt: at.Add(time.Minute), Kind: "response", Provider: "chatgpt.com", Source: "browser", Tool: "chrome", Action: "observed", Characters: 1, Labels: []string{}, Detector: "network", PolicyRevision: effective.Revision, CatalogRevision: &revision},
	}
	x := ingestBatchFixture{f: p.observabilityFixture, credential: credential, device: device, events: events, counts: &ingestQueryCounts{}}
	requestCoordinatedSourceRetirement(t, p)
	response := x.call(t, events, 503)
	var body struct {
		Error    string   `json:"error"`
		Accepted []string `json:"accepted_ids"`
	}
	if err = json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.Error != "storage_not_ready" || len(body.Accepted) != 0 || response.Header().Get("Retry-After") != "2" {
		t.Fatal("temporary source conflict returned an acknowledgement or lost retry guidance", body.Error, len(body.Accepted), err)
	}
	counts := func(want int) {
		t.Helper()
		var facts, receipts, work int
		if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2),
 (SELECT count(*) FROM public.event_registry WHERE organization_id=$1 AND device_id=$2),
 (SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND device_id=$2 AND family='shadow')`, p.org, device).Scan(&facts, &receipts, &work); err != nil || facts != want || receipts != want || work != min(want, 1) {
			t.Fatal("source conflict or replay changed facts, stable receipts, or invalidation", facts, receipts, work, err)
		}
	}
	counts(0)
	retiring, err := beginReadmodelWork(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(retiring)
	var exclusive bool
	if err = retiring.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement($1)`, p.org).Scan(&exclusive); err != nil || !exclusive {
		t.Fatal(exclusive, err)
	}
	if err = lockConversationGlobalRetirementSource(ctx, retiring); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		t.Fatal(err)
	}
	requestCtx, stop := context.WithTimeout(ctx, time.Second)
	request := httptest.NewRequest("POST", "/v2/events", bytes.NewReader(encoded)).WithContext(requestCtx)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+credential)
	blockedResponse := httptest.NewRecorder()
	p.a.Handler().ServeHTTP(blockedResponse, request)
	stop()
	requireHTTP(t, blockedResponse, 503)
	if err = json.Unmarshal(blockedResponse.Body.Bytes(), &body); err != nil || body.Error != "storage_not_ready" || len(body.Accepted) != 0 {
		t.Fatal("source writer waited for root DDL before checking its coordinator", body.Error, err)
	}
	if err = retiring.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	counts(0)
	release, err := beginReadmodelWork(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(release)
	var released bool
	if err = release.QueryRow(ctx, `SELECT public.release_conversation_global_retirement($1,$2)`, p.org, conversationFoldLease).Scan(&released); err != nil || !released {
		t.Fatal(released, err)
	}
	if err = release.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 2; n++ {
		response = x.call(t, events, 200)
		var accepted struct {
			IDs []string `json:"accepted_ids"`
		}
		if err = json.Unmarshal(response.Body.Bytes(), &accepted); err != nil || len(accepted.IDs) != 2 || accepted.IDs[0] != events[0].ID || accepted.IDs[1] != events[1].ID {
			t.Fatal("retry changed the stable acknowledgement", accepted.IDs, err)
		}
		counts(2)
	}
}

func TestConversationGlobalProducerHTTPCompletionsDeclineBeforeSourceRootAndRetry(t *testing.T) {
	p, pool := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	credential := randomToken()
	if _, err := p.admin.Exec(ctx, `UPDATE public.devices SET credential_hash=$2 WHERE organization_id=$1 AND id=$3`, p.org, hash(credential), p.device); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-completion-scope", "")
	if _, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(map[string]any{"completions": []V2Completion{{ID: "d7820000-0000-4000-8000-000000000001", ConversationID: "synthetic-completed-conversation"}}})
	if err != nil {
		t.Fatal(err)
	}
	call := func(want int) {
		t.Helper()
		short, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		request := httptest.NewRequest("POST", "/v2/events/complete", bytes.NewReader(encoded)).WithContext(short)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+credential)
		response := httptest.NewRecorder()
		p.a.Handler().ServeHTTP(response, request)
		requireHTTP(t, response, want)
		var body struct {
			Error string   `json:"error"`
			IDs   []string `json:"applied_ids"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if want == 503 {
			if body.Error != "storage_not_ready" || len(body.IDs) != 0 || response.Header().Get("Retry-After") != "2" {
				t.Fatal("blocked completion acknowledged a mutation or lost retry guidance", body.Error, len(body.IDs))
			}
		} else if len(body.IDs) != 1 || body.IDs[0] != "d7820000-0000-4000-8000-000000000001" {
			t.Fatal("completion retry lost its stable identity", body.IDs)
		}
	}
	requestCoordinatedSourceRetirement(t, p)
	call(503)
	retire, err := beginReadmodelWork(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(retire)
	var held bool
	if err = retire.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement($1)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal(held, err)
	}
	if err = lockConversationGlobalRetirementSource(ctx, retire); err != nil {
		t.Fatal(err)
	}
	call(503)
	var conversation string
	var pending int
	if err = retire.QueryRow(ctx, `SELECT conversation_id,(SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND device_id=$2 AND family='shadow')
 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id='d7820000-0000-4000-8000-000000000001'`, p.org, p.device).Scan(&conversation, &pending); err != nil || conversation != "" || pending != 0 {
		t.Fatal("blocked completion modified source or invalidation", conversation != "", pending, err)
	}
	if err = retire.QueryRow(ctx, `SELECT public.release_conversation_global_retirement($1,$2)`, p.org, conversationFoldLease).Scan(&held); err != nil || !held {
		t.Fatal(held, err)
	}
	if err = retire.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	call(200)
	call(200)
	if err = p.admin.QueryRow(ctx, `SELECT conversation_id FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id='d7820000-0000-4000-8000-000000000001'`, p.org, p.device).Scan(&conversation); err != nil || conversation != "synthetic-completed-conversation" {
		t.Fatal("retried completion did not fill its metadata", conversation != "", err)
	}
	if _, err = processConversationGlobalBatch(ctx, pool, p.org, 64, 0); err != nil {
		t.Fatal(err)
	}
	assertConversationWorkerSource(t, p)
}

func TestConversationGlobalProducerExistingCoordinatedWriteFinishesBeforeRetirement(t *testing.T) {
	p, pool := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-24 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	producer := beginCoordinatedSourceFixture(t, p)
	if _, err := producer.Exec(ctx, coordinatedSourceFixtureInsert, p.org, p.device, 1, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	requestCoordinatedSourceRetirement(t, p)
	if _, err := producer.Exec(ctx, coordinatedSourceFixtureInsert, p.org, p.device, 2, at.Add(2*time.Minute)); err != nil {
		t.Fatal("committed intent interrupted an already coordinated source batch", err)
	}
	retire, err := beginReadmodelWork(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(retire)
	var held bool
	if err = retire.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement($1)`, p.org).Scan(&held); err != nil || held {
		t.Fatal("retirement overtook uncommitted coordinated source", held, err)
	}
	if err = producer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = retire.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement($1)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal("committed producer kept retirement blocked", held, err)
	}
	var facts, work int
	if err = retire.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND id IN ('d7900000-0000-4000-8000-000000000001','d7900000-0000-4000-8000-000000000002')),
 (SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow')`, p.org).Scan(&facts, &work); err != nil || facts != 2 || work != 1 {
		t.Fatal("in-flight facts and invalidation did not commit together", facts, work, err)
	}
	if err = retire.QueryRow(ctx, `SELECT public.release_conversation_global_retirement($1,$2)`, p.org, conversationFoldLease).Scan(&held); err != nil || !held {
		t.Fatal(held, err)
	}
	if err = retire.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if pass, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0); err != nil || pass.Published != 1 {
		t.Fatal(pass, err)
	}
	assertConversationWorkerSource(t, p)
}

func TestConversationGlobalProducerRuntimeAcquiresScopeWithoutPrivateHelperAuthority(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-24 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, coordinatedSourceFixtureInsert, p.org, p.device, 1, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var held bool
	if err = tx.QueryRow(ctx, `WITH key AS(SELECT hashtextextended('milvago.global-conversation/org/'||$1::text,0) AS id)
 SELECT EXISTS(SELECT 1 FROM pg_locks l,key k WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='advisory' AND l.objsubid=1 AND l.mode='ShareLock'
 AND l.classid=((k.id>>32)&4294967295)::oid AND l.objid=(k.id&4294967295)::oid AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database()))`, p.org).Scan(&held); err != nil || !held {
		t.Fatal("runtime source mutation did not hold its organization scope", held, err)
	}
	if _, err = tx.Exec(ctx, `SAVEPOINT producer_authority`); err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `SELECT public.request_conversation_global_retirement($1,$2)`, p.org, conversationFoldLease)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "42501" {
		t.Fatal("runtime gained maintenance authority", err)
	}
	if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT producer_authority; RELEASE SAVEPOINT producer_authority`); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestConversationGlobalProducerSourceEntryKeepsTenantAndCatalogBoundaries(t *testing.T) {
	p, pool := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	runtime, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(runtime)
	if _, err = runtime.Exec(ctx, `CREATE TEMP TABLE pg_proc ON COMMIT DROP AS SELECT * FROM pg_catalog.pg_proc WITH NO DATA; DISCARD PLANS; SAVEPOINT source_entry_scope`); err != nil {
		t.Fatal(err)
	}
	var ready bool
	if err = runtime.QueryRow(ctx, `SELECT public.ingest_pipeline_ready($1)`, runtimeSchemaVersion).Scan(&ready); err != nil || !ready {
		t.Fatal("temporary catalog shadow changed serving readiness", ready, err)
	}
	_, err = runtime.Exec(ctx, `SELECT public.try_conversation_global_ingest_scope('4c420000-0000-4000-8000-000000000999')`)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "42501" {
		t.Fatal("source entry accepted a foreign organization", err)
	}
	if _, err = runtime.Exec(ctx, `ROLLBACK TO SAVEPOINT source_entry_scope; RELEASE SAVEPOINT source_entry_scope`); err != nil {
		t.Fatal(err)
	}
	if err = runtime.QueryRow(ctx, `SELECT public.try_conversation_global_ingest_scope($1)`, p.org).Scan(&ready); err != nil || !ready {
		t.Fatal("narrow source entry could not coordinate its own tenant", ready, err)
	}
	if err = runtime.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	projector, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = projector.Exec(ctx, `SELECT public.try_conversation_global_ingest_scope($1)`, p.org)
	rollbackReadmodelWork(projector)
	if !errors.As(err, &failure) || failure.Code != "42501" {
		t.Fatal("projector gained another serving entry", err)
	}
	owner, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	if _, err = owner.Exec(ctx, `CREATE TEMP TABLE pg_proc ON COMMIT DROP AS SELECT * FROM pg_catalog.pg_proc WITH NO DATA`); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationGlobalIngest(ctx, owner, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("temporary catalog shadow changed source initialization", err)
	}
	if _, err = owner.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.try_conversation_global_ingest_scope(uuid) TO pg_read_all_stats`); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationGlobalIngest(ctx, owner, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("source initializer blessed an unexpected serving coordinator grant")
	}
}
