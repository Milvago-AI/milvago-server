package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newConversationGlobalWorkerFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newConversationGlobalFoldFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationGlobalWorker(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cleanup, err := p.admin.Begin(ctx)
		if err != nil {
			t.Error(err)
			return
		}
		defer rollbackReadmodelWork(cleanup)
		if err = initializeIngestPipeline(ctx, cleanup, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
			t.Error(err)
			return
		}
		if _, err := cleanup.Exec(ctx, `DROP FUNCTION IF EXISTS public.publish_conversation_global_hours(uuid,uuid[],timestamptz[]),public.try_conversation_global_ingest_scope(uuid)`); err != nil {
			t.Error(err)
			return
		}
		if err = cleanup.Commit(ctx); err != nil {
			t.Error(err)
		}
	})
	return p, pool
}

func seedConversationWorkerSource(t *testing.T, p *projectionFixture, at time.Time, number int, correlation, conversation string) {
	t.Helper()
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	seedGlobalSource(t, p, tx, number, at, "prompt", correlation, conversation)
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func assertConversationWorkerSource(t *testing.T, p *projectionFixture) {
	t.Helper()
	tx, err := tenantTx(context.Background(), p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	assertGlobalSourceOracle(t, p, tx, 0, nil)
}

func TestConversationGlobalWorkerPublishesRealMarkersWithRestrictedPrincipal(t *testing.T) {
	p, pool := newConversationGlobalWorkerFixture(t)
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-16 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-worker-link", "")
	seedConversationWorkerSource(t, p, at.Add(time.Hour+time.Minute), 2, "synthetic-worker-link", "synthetic-worker-conversation")
	seedPresenceReadmodel(t, p, at.Add(2*time.Minute), 111, "chatgpt.com", "observed", "presence")
	pass, err := processConversationGlobalBatch(context.Background(), pool, p.org, 64, 0)
	if err != nil || pass.Published != 2 || pass.Deferred != 0 {
		t.Fatal("restricted worker did not atomically publish its real source hours", pass, err)
	}
	assertConversationWorkerSource(t, p)
	var pending, visits int
	if err = p.admin.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1),
 (SELECT coalesce(sum(visits),0) FROM public.readmodel_presence_hours WHERE organization_id=$1)`, p.org).Scan(&pending, &visits); err != nil || pending != 0 || visits != 1 {
		t.Fatal("global publication lost marker acknowledgement or presence", pending, visits, err)
	}
}

func TestConversationGlobalWorkerPublishesOldestAvailableDevicesFirst(t *testing.T) {
	p, pool := newConversationGlobalWorkerFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	const old = "f7830000-0000-4000-8000-00000000000"
	const recent = "07830000-0000-4000-8000-00000000000"
	at := time.Now().UTC().Truncate(time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	for _, prefix := range []string{old, recent} {
		tag, err := p.admin.Exec(ctx, `INSERT INTO public.devices
 (organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1::uuid,id,sha256(convert_to($1::uuid::text||id::text,'UTF8')),
 'Synthetic publication order','windows','0.7.0','approved'
 FROM (SELECT ($2||n::text)::uuid id FROM generate_series(1,2) n) d`, p.org, prefix)
		if err != nil || tag.RowsAffected() != 2 {
			t.Fatal("wrong device block", tag.RowsAffected(), err)
		}
		tag, err = p.admin.Exec(ctx, `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector,conversation_id,correlation_id)
 SELECT $1,d.id,gen_random_uuid(),$2,'prompt','chatgpt.com','browser','chrome','observed',1,12,'unknown',
 'network','synthetic-order-thread-'||d.id::text,'synthetic-order-correlation-'||d.id::text
 FROM public.devices d WHERE d.organization_id=$1 AND d.id::text LIKE $3||'%'`, p.org, at.Add(time.Millisecond), prefix)
		if err != nil || tag.RowsAffected() != 2 {
			t.Fatal("wrong fact block", tag.RowsAffected(), err)
		}
	}
	var ordered bool
	if err := p.admin.QueryRow(ctx, `SELECT
 count(*)=4 AND
 max(queued_at) FILTER (WHERE device_id::text LIKE $2||'%')<
 min(queued_at) FILTER (WHERE device_id::text LIKE $3||'%')
 FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow'`, p.org, old, recent).Scan(&ordered); err != nil || !ordered {
		t.Fatal("fixture did not preserve marker age", err)
	}
	pass, err := processConversationGlobalBatch(ctx, pool, p.org, 2, 0)
	if err != nil || pass.Claimed != 2 || pass.Published != 2 || pass.Deferred != 0 {
		t.Fatal("native worker failed its bounded publication", pass, err)
	}
	var oldPending, recentPending, oldPublished, recentPublished int
	if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow' AND device_id::text LIKE $2||'%'),
 (SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow' AND device_id::text LIKE $3||'%'),
 (SELECT count(*) FROM public.readmodel_conversation_correlations WHERE organization_id=$1 AND device_id::text LIKE $2||'%'),
 (SELECT count(*) FROM public.readmodel_conversation_correlations WHERE organization_id=$1 AND device_id::text LIKE $3||'%')`, p.org, old, recent).
		Scan(&oldPending, &recentPending, &oldPublished, &recentPublished); err != nil {
		t.Fatal(err)
	}
	t.Logf("shadow_marker_age_order old_pending=%d recent_pending=%d old_published=%d recent_published=%d", oldPending, recentPending, oldPublished, recentPublished)
	if oldPending != 0 || recentPending != 2 || oldPublished != 2 || recentPublished != 0 {
		t.Fatal("newer markers overtook the oldest available markers")
	}
	pass, err = processConversationGlobalBatch(ctx, pool, p.org, 2, 0)
	if err != nil || pass.Published != 2 || pass.Deferred != 0 {
		t.Fatal("remaining work could not be published in the next pass", pass, err)
	}
	assertConversationWorkerSource(t, p)
}

func TestConversationGlobalWorkerKeepsDifferentSourceDaysInSeparateTransactions(t *testing.T) {
	p, pool := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-64 * time.Hour)
	for n := 0; n < 3; n++ {
		hour := at.Add(time.Duration(n) * 24 * time.Hour)
		prepareFixtureFactDay(t, p.admin, hour)
		seedConversationWorkerSource(t, p, hour.Add(time.Minute), n+1, "synthetic-worker-calendar", "")
	}
	for n := 0; n < 3; n++ {
		pass, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
		if err != nil || pass.Published != 1 {
			t.Fatal("one global transaction combined different source days", n, pass, err)
		}
	}
	pass, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
	if err != nil || pass.Claimed != 0 {
		t.Fatal("day-bounded worker lost marker progress", pass, err)
	}
	assertConversationWorkerSource(t, p)
}

func TestConversationGlobalWorkerActivationFencesLegacyConversationAcknowledgement(t *testing.T) {
	p, pool := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-worker-cutover", "")
	legacy, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildShadowBuckets)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "42501" || legacy.Published != 0 || legacy.Deferred != 1 {
		t.Fatal("legacy worker acknowledged v3 work without global publication", legacy, err)
	}
	var pending int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1`, p.org).Scan(&pending); err != nil || pending != 1 {
		t.Fatal("legacy cutover lost its conversation marker", pending, err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.readmodel_work SET available_at=statement_timestamp() WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	current, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
	if err != nil || current.Published != 1 {
		t.Fatal("current worker did not consume legacy-fenced work", current, err)
	}
	assertConversationWorkerSource(t, p)
}

func TestConversationGlobalWorkerTracksGraceFactMutationAndDeletionBeforePhysicalDrop(t *testing.T) {
	p, pool := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096).Add(8 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-grace-mutation", "")
	for phase := 0; phase < 3; phase++ {
		pass, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
		if err != nil || pass.Published != 1 {
			t.Fatal("retained grace fact did not leave a durable invalidation", phase, pass, err)
		}
		assertConversationWorkerSource(t, p)
		if phase == 0 {
			if _, err = p.admin.Exec(ctx, `UPDATE public.shadow_events SET conversation_id='synthetic-grace-updated' WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000001'`, p.org); err != nil {
				t.Fatal(err)
			}
		} else if phase == 1 {
			if _, err = p.admin.Exec(ctx, `DELETE FROM public.shadow_events WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000001'`, p.org); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestConversationGlobalWorkerDoesNotAcknowledgeAnInFlightSourceProducer(t *testing.T) {
	p, pool := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-worker-inflight", "")
	producer, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(producer)
	seedGlobalSource(t, p, producer, 2, at.Add(2*time.Minute), "response", "synthetic-worker-inflight", "synthetic-worker-final")
	pass, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
	if err != nil || pass.Claimed != 0 {
		t.Fatal("worker published before producer released its durable marker", pass, err)
	}
	check, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	var pending int
	if err = check.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1`, p.org).Scan(&pending); err != nil || pending != 1 {
		rollbackReadmodelWork(check)
		t.Fatal("producer's marker disappeared", pending, err)
	}
	rollbackReadmodelWork(check)
	if err = producer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	pass, err = processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
	if err != nil || pass.Published != 1 {
		t.Fatal("worker did not resume after producer commit", pass, err)
	}
	assertConversationWorkerSource(t, p)
}

func TestConversationGlobalWorkerLateFailureKeepsMarkerAndRetriesAllModels(t *testing.T) {
	p, pool := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-worker-fault", "")
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_worker_fail() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'synthetic private worker key'; END $f$;
 CREATE TRIGGER synthetic_worker_fail AFTER INSERT ON public.readmodel_conversation_global FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_worker_fail()`); err != nil {
		t.Fatal(err)
	}
	pass, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Message != "private global conversation source publication failed" || pass.Deferred != 1 || pass.Published != 0 {
		t.Fatal("late global failure was acknowledged or lost its redaction", pass, err)
	}
	var raw, canonical, hours, pending, attempts int
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_conversation_raw WHERE organization_id=$1),
 (SELECT count(*) FROM public.readmodel_conversation_global WHERE organization_id=$1),(SELECT count(*) FROM public.readmodel_conversation_starts WHERE organization_id=$1),
 count(*),coalesce(max(attempts),0) FROM public.readmodel_work WHERE organization_id=$1`, p.org).Scan(&raw, &canonical, &hours, &pending, &attempts); err != nil || raw != 0 || canonical != 0 || hours != 0 || pending != 1 || attempts != 1 {
		t.Fatal("deferred worker retained half a model or lost its marker", raw, canonical, hours, pending, attempts, err)
	}
	if _, err = p.admin.Exec(ctx, `DROP TRIGGER synthetic_worker_fail ON public.readmodel_conversation_global; DROP FUNCTION public.synthetic_worker_fail()`); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.readmodel_work SET available_at=statement_timestamp() WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	pass, err = processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
	if err != nil || pass.Published != 1 {
		t.Fatal("global worker retry did not finish", pass, err)
	}
	assertConversationWorkerSource(t, p)
}

func TestConversationGlobalWorkerLeavesBusyDeviceAndPublishesIndependentScope(t *testing.T) {
	p, pool := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	other := *p
	other.device = "4c410000-0000-4000-8000-000000000444"
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,decode(repeat('ab',32),'hex'),'Synthetic worker peer','test','test','approved')`, p.org, other.device); err != nil {
		t.Fatal(err)
	}
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-worker-busy", "")
	seedConversationWorkerSource(t, &other, at.Add(time.Minute), 1, "synthetic-worker-peer", "")
	busy, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(busy)
	var held bool
	if err = busy.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal(err)
	}
	var device string
	if err = busy.QueryRow(ctx, `SELECT id::text FROM public.readmodel_lock_devices($1,ARRAY[$2::uuid],true) d(id)`, p.org, p.device).Scan(&device); err != nil {
		t.Fatal(err)
	}
	if err = busy.QueryRow(ctx, `SELECT id::text FROM public.try_conversation_global_devices($1,ARRAY[$2::uuid],1) d(id)`, p.org, p.device).Scan(&device); err != nil {
		t.Fatal(err)
	}
	pass, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
	if err != nil || pass.Published != 1 {
		t.Fatal("busy device stalled independent global publication", pass, err)
	}
	assertConversationWorkerSource(t, &other)
	if err = busy.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	pass, err = processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
	if err != nil || pass.Published != 1 {
		t.Fatal("released device did not resume", pass, err)
	}
	assertConversationWorkerSource(t, p)
}

func TestConversationGlobalWorkerRetirementIntentDefersBeforeClaimingMarkers(t *testing.T) {
	p, pool := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-worker-intent", "")
	request, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	var held bool
	if err = request.QueryRow(ctx, `SELECT public.request_conversation_global_retirement($1,$2)`, p.org, conversationFoldLease).Scan(&held); err != nil || !held {
		rollbackReadmodelWork(request)
		t.Fatal(err)
	}
	if err = request.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	pass, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
	if err != nil || pass.Claimed != 0 || pass.Deferred != 0 {
		t.Fatal("worker claimed a marker while retirement intent was active", pass, err)
	}
	release, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if err = release.QueryRow(ctx, `SELECT public.release_conversation_global_retirement($1,$2)`, p.org, conversationFoldLease).Scan(&held); err != nil || !held {
		rollbackReadmodelWork(release)
		t.Fatal(err)
	}
	if err = release.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	pass, err = processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
	if err != nil || pass.Published != 1 {
		t.Fatal("worker did not resume after retirement intent cleared", pass, err)
	}
	assertConversationWorkerSource(t, p)
}

func TestConversationGlobalWorkerKeepsPublicEntryNarrowAndLegacyModeClosed(t *testing.T) {
	p, pool := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	check := func(principal *pgxpool.Pool, query, code string) {
		t.Helper()
		tx, err := tenantTx(ctx, principal, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, query, p.org, p.device)
		rollbackReadmodelWork(tx)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code {
			t.Fatal("global worker entry accepted excessive authority", code, err)
		}
	}
	check(p.a.db, `SELECT public.publish_conversation_global_hours($1,ARRAY[$2::uuid],ARRAY[date_trunc('hour',statement_timestamp(),'UTC')])`, "42501")
	check(pool, `SELECT public.publish_conversation_global_hours($1,ARRAY[$2::uuid],ARRAY[date_trunc('hour',statement_timestamp(),'UTC')])`, "55000")
	check(pool, `SELECT public.publish_conversation_global_hours($1,ARRAY[$2::uuid,$2::uuid],ARRAY[date_trunc('hour',statement_timestamp(),'UTC'),date_trunc('hour',statement_timestamp(),'UTC')])`, "22023")
	check(pool, `SELECT public.publish_conversation_global_hours('00000000-0000-4000-8000-000000000001',ARRAY[$2::uuid],ARRAY[date_trunc('hour',statement_timestamp(),'UTC')]) WHERE $1::uuid IS NOT NULL`, "42501")
	check(pool, `SELECT public.rebuild_conversation_globals($1,ARRAY[$2::uuid],ARRAY[date_trunc('hour',statement_timestamp(),'UTC')])`, "42501")
	owner, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	if _, err = owner.Exec(ctx, `SAVEPOINT synthetic_worker_legacy_mode`); err != nil {
		t.Fatal(err)
	}
	if err = initializeReadmodelProjector(ctx, owner, "milvago_projector"); err == nil {
		t.Fatal("legacy projector initializer certified opt-in global privileges")
	}
	if _, err = owner.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_worker_legacy_mode; RELEASE SAVEPOINT synthetic_worker_legacy_mode; SAVEPOINT synthetic_worker_source_grant`); err != nil {
		t.Fatal(err)
	}
	if _, err = owner.Exec(ctx, `GRANT SELECT(conversation_id) ON public.shadow_events TO milvago_projector`); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationGlobalWorker(ctx, owner, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("global mode certified direct opaque source-column read access")
	}
	if _, err = owner.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_worker_source_grant; RELEASE SAVEPOINT synthetic_worker_source_grant`); err != nil {
		t.Fatal(err)
	}
	if _, err = owner.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.publish_conversation_global_hours(uuid,uuid[],timestamptz[]) TO pg_read_all_stats`); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationGlobalWorker(ctx, owner, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("global worker certified unexpected entry-point authority")
	}
}
