package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newConversationDirectoryFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newRestrictedProjectorFixture(t)
	tx, err := p.admin.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationDirectory(context.Background(), tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	return p, pool
}

func seedConversationDirectory(t *testing.T, p *projectionFixture, at time.Time, number int, correlation, conversation string) {
	t.Helper()
	prepareFixtureFactDay(t, p.admin, at)
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector,correlation_id,conversation_id)
 VALUES($1,$2,$3,$4,'prompt','synthetic-conversation.example.invalid','browser','chrome','observed',1,1,'unknown','conversation',$5,$6)`,
		p.org, p.device, fmt.Sprintf("d7500000-0000-4000-8000-%012d", number), at, correlation, conversation); err != nil {
		t.Fatal(err)
	}
}

func assertConversationDirectoryMatchesSource(t *testing.T, p *projectionFixture, keys []string) map[string]string {
	t.Helper()
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		t.Fatal(err)
	}
	queries := []string{
		`SELECT e.correlation_id,min(e.conversation_id) FROM public.shadow_event_metadata e
 WHERE e.organization_id=$1 AND e.device_id=$2 AND e.source='browser' AND e.tool='chrome'
 AND e.provider='synthetic-conversation.example.invalid' AND e.correlation_id<>'' AND e.correlation_id=ANY($3::text[])
 AND e.conversation_id<>'' AND e.occurred_at>=(SELECT public.conversation_retained_after()) AND e.occurred_at<=statement_timestamp() GROUP BY e.correlation_id`,
		`SELECT * FROM public.read_conversation_correlations($1,$2,'browser','chrome','synthetic-conversation.example.invalid',$3)`,
		`SELECT * FROM public.milvago_conversation_correlation_keys($1,$2,'browser','chrome','synthetic-conversation.example.invalid',$3)`,
	}
	results := make([]map[string]string, 0, 2)
	for _, query := range queries {
		rows, err := tx.Query(ctx, query, p.org, p.device, keys)
		if err != nil {
			t.Fatal(err)
		}
		values := map[string]string{}
		for rows.Next() {
			var key, value string
			if err = rows.Scan(&key, &value); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			if _, duplicate := values[key]; duplicate {
				t.Fatal("conversation directory returned a duplicate correlation")
			}
			values[key] = value
		}
		if err = rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
		results = append(results, values)
	}
	for _, result := range results[1:] {
		if !maps.Equal(results[0], result) {
			t.Fatal("conversation directory differs from the retained-source minimum", results)
		}
	}
	return results[1]
}

func drainFixtureConversationDirectory(t *testing.T, p *projectionFixture, pool *pgxpool.Pool) {
	t.Helper()
	for range 100 {
		pass, err := processReadmodelBatch(context.Background(), pool, p.org, 64, rebuildShadowBuckets)
		if err != nil || pass.Deferred != 0 {
			t.Fatal("combined shadow publication did not commit every model", pass, err)
		}
		if pass.Claimed == 0 {
			return
		}
	}
	t.Fatal("conversation fixture did not drain")
}

func certifyFixtureConversationDirectory(t *testing.T, p *projectionFixture) {
	t.Helper()
	// All fixture source hours have already been published. This owner-only
	// certificate is not evidence for the production backfill coordinator.
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO readmodel_conversation_coverage(organization_id,covered_from,covered_to)
 VALUES($1,date_trunc('day',statement_timestamp(),'UTC')-1095*interval '24 hours',date_trunc('day',statement_timestamp(),'UTC')+interval '48 hours')
 ON CONFLICT(organization_id) DO UPDATE SET covered_from=excluded.covered_from,covered_to=excluded.covered_to`, p.org); err != nil {
		t.Fatal(err)
	}
}

func TestReadmodelWorkerModelsSelectChangedInputsAndMergeOldNew(t *testing.T) {
	p, pool := newConversationDirectoryFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-48 * time.Hour)
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_forbid_unrelated_model() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN RAISE EXCEPTION 'synthetic unrelated projection'; END $f$;
 CREATE TRIGGER synthetic_forbid_presence BEFORE INSERT ON readmodel_presence_buckets
 FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_forbid_unrelated_model()`); err != nil {
		t.Fatal(err)
	}
	mask := func(hour time.Time, want int16) {
		t.Helper()
		var got int16
		if err := p.admin.QueryRow(ctx, `SELECT dirty_models FROM readmodel_work WHERE organization_id=$1 AND device_id=$2 AND family='shadow' AND bucket_start=$3`, p.org, p.device, hour).Scan(&got); err != nil || got != want {
			t.Fatal("source change lost its durable model scope", got, want, err)
		}
	}
	publish := func() {
		t.Helper()
		if pass, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildShadowBuckets); err != nil || pass.Published != 1 || pass.Deferred != 0 {
			t.Fatal("targeted projection failed or lost its marker", pass, err)
		}
	}
	seedConversationDirectory(t, p, at, 1, "synthetic-model-scope", "thread-a")
	mask(at, 2)
	publish()
	var count int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_conversation_correlations WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3 AND conversation_id='thread-a'`, p.org, p.device, at).Scan(&count); err != nil || count != 1 {
		t.Fatal("conversation-only publication lost its source minimum", count, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER synthetic_forbid_presence ON readmodel_presence_buckets;
 CREATE TRIGGER synthetic_forbid_conversation BEFORE DELETE ON readmodel_conversation_correlations
 FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_forbid_unrelated_model()`); err != nil {
		t.Fatal(err)
	}
	seedPresenceReadmodel(t, p, at.Add(time.Hour), 901, "synthetic-conversation.example.invalid", "observed", "presence")
	mask(at.Add(time.Hour), 1)
	publish()
	if err := p.admin.QueryRow(ctx, `SELECT coalesce(sum(visits),0)::integer FROM readmodel_presence_hours WHERE organization_id=$1 AND device_id=$2`, p.org, p.device).Scan(&count); err != nil || count != 1 {
		t.Fatal("presence-only publication lost its exact visits", count, err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE TRIGGER synthetic_forbid_presence BEFORE INSERT ON readmodel_presence_buckets
 FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_forbid_unrelated_model()`); err != nil {
		t.Fatal(err)
	}
	seedConversationDirectory(t, p, at.Add(2*time.Hour), 2, "", "")
	mask(at.Add(2*time.Hour), 0)
	publish()
	if _, err := p.admin.Exec(ctx, `UPDATE shadow_events SET detector='presence',correlation_id='',conversation_id=''
 WHERE organization_id=$1 AND device_id=$2 AND id='d7500000-0000-4000-8000-000000000001'`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	// Both OLD and NEW are in the same hour. Dropping the second enqueue here
	// would retain only the old correlation bit and lose the new presence fact.
	mask(at, 3)
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER synthetic_forbid_presence ON readmodel_presence_buckets;
 DROP TRIGGER synthetic_forbid_conversation ON readmodel_conversation_correlations;
 DROP FUNCTION public.synthetic_forbid_unrelated_model()`); err != nil {
		t.Fatal(err)
	}
	publish()
	var visits, correlations, source, work int
	if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT coalesce(sum(visits),0)::integer FROM readmodel_presence_hours WHERE organization_id=$1 AND device_id=$2),
 (SELECT count(*) FROM readmodel_conversation_correlations WHERE organization_id=$1 AND device_id=$2),
 (SELECT count(*) FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND provider='synthetic-conversation.example.invalid'),
 (SELECT count(*) FROM readmodel_work WHERE organization_id=$1 AND device_id=$2)`, p.org, p.device).Scan(&visits, &correlations, &source, &work); err != nil || visits != 2 || correlations != 0 || source != 3 || work != 0 {
		t.Fatal("model transition changed exact source custody or retained the old correlation", visits, correlations, source, work, err)
	}
}

func TestReadmodelWorkerModelsBackfillWidensPendingInputs(t *testing.T) {
	p, pool := newConversationDirectoryFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -2)
	at := day.Add(time.Hour)
	seedConversationDirectory(t, p, at, 1, "synthetic-backfill-scope", "thread-a")
	var queued time.Time
	var mask int16
	if err := p.admin.QueryRow(ctx, `SELECT dirty_models,queued_at FROM readmodel_work WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3`, p.org, p.device, at).Scan(&mask, &queued); err != nil || mask != 2 {
		t.Fatal("fixture did not start with narrow source work", mask, err)
	}
	if pass, err := conversationBackfillBatch(ctx, pool, p.org, day, 500); err != nil || !pass.Completed || pass.Queued != 1 {
		t.Fatal("backfill failed to widen a pending source marker", pass, err)
	}
	var after time.Time
	if err := p.admin.QueryRow(ctx, `SELECT dirty_models,queued_at FROM readmodel_work WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3`, p.org, p.device, at).Scan(&mask, &after); err != nil || mask != 3 || !after.Equal(queued) {
		t.Fatal("backfill omitted a model or reset the original queue age", mask, err)
	}
	if pass, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildShadowBuckets); err != nil || pass.Published != 1 {
		t.Fatal("backfill could not publish the complete model set", pass, err)
	}
	var headers, correlations int
	if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM readmodel_presence_buckets WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3),
 (SELECT count(*) FROM readmodel_conversation_correlations WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3)`, p.org, p.device, at).Scan(&headers, &correlations); err != nil || headers != 1 || correlations != 1 {
		t.Fatal("backfill did not retain its complete publication behavior", headers, correlations, err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO readmodel_work(organization_id,device_id,device_scoped,family,bucket_start) VALUES($1,$2,true,'shadow',$3)`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT dirty_models FROM readmodel_work WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3`, p.org, p.device, at).Scan(&mask); err != nil || mask != 3 {
		t.Fatal("legacy repair enqueue default did not include every model", mask, err)
	}
	base := readmodelBucket{OrganizationID: p.org, DeviceID: p.device, DeviceScoped: true, Family: "shadow", Start: at, ModelsKnown: true}
	for _, invalid := range []readmodelBucket{
		{OrganizationID: p.org, DeviceID: p.device, Family: "shadow", Start: at, ModelsKnown: true},
		{OrganizationID: p.org, DeviceID: p.device, DeviceScoped: true, Family: "health", Start: at, ModelsKnown: true},
		{OrganizationID: p.org, DeviceID: p.device, DeviceScoped: true, Family: "shadow", Start: at.Add(time.Second), ModelsKnown: true},
		{OrganizationID: p.org, DeviceID: p.device, DeviceScoped: true, Family: "shadow", Start: at, ModelsKnown: true, DirtyModels: -1},
		{OrganizationID: p.org, DeviceID: p.device, DeviceScoped: true, Family: "shadow", Start: at, ModelsKnown: true, DirtyModels: 4},
	} {
		if err := rebuildShadowBuckets(ctx, nil, []readmodelBucket{invalid}); err == nil {
			t.Fatal("a no-op model set bypassed publication scope validation")
		}
	}
	if err := rebuildShadowBuckets(ctx, nil, []readmodelBucket{base, base}); err == nil {
		t.Fatal("duplicate no-op model scopes were accepted")
	}
}

func TestReadmodelConversationCorrelationsKeepRetainedHistoryAndDirtyDayChanges(t *testing.T) {
	p, pool := newConversationDirectoryFixture(t)
	at := time.Now().UTC().Truncate(time.Hour).Add(-48 * time.Hour)
	seedConversationDirectory(t, p, at, 1, "shared", "thread-b")
	seedConversationDirectory(t, p, at.Add(time.Minute), 2, "shared", "thread-c")
	seedConversationDirectory(t, p, at.Add(-20*24*time.Hour), 3, "older", "thread-ä")
	seedConversationDirectory(t, p, at.Add(-20*24*time.Hour+time.Minute), 4, "older", "Thread-A")
	seedConversationDirectory(t, p, at.Add(2*time.Minute), 5, "unresolved", "")
	keys := []string{"shared", "older", "unresolved", "absent"}
	assertConversationDirectoryMatchesSource(t, p, keys)
	drainFixtureConversationDirectory(t, p, pool)
	certifyFixtureConversationDirectory(t, p)
	values := assertConversationDirectoryMatchesSource(t, p, keys)
	if values["shared"] != "thread-b" || len(values) != 2 {
		t.Fatal("conversation directory changed its scope or missing-key semantics", values)
	}
	seedConversationDirectory(t, p, at.Add(3*time.Minute), 6, "shared", "thread-a")
	seedConversationDirectory(t, p, at.Add(4*time.Minute), 7, "older", "ä-thread")
	if values = assertConversationDirectoryMatchesSource(t, p, keys); values["shared"] != "thread-a" {
		t.Fatal("a late source event was hidden by the older directory", values)
	}
	drainFixtureConversationDirectory(t, p, pool)
	assertConversationDirectoryMatchesSource(t, p, keys)
	if _, err := p.admin.Exec(context.Background(), `DELETE FROM shadow_events WHERE organization_id=$1 AND device_id=$2
 AND occurred_at=$3 AND id='d7500000-0000-4000-8000-000000000006'`, p.org, p.device, at.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if values = assertConversationDirectoryMatchesSource(t, p, keys); values["shared"] != "thread-b" {
		t.Fatal("a deleted minimum survived in the visible directory", values)
	}
	drainFixtureConversationDirectory(t, p, pool)
	assertConversationDirectoryMatchesSource(t, p, keys)
	if _, err := p.admin.Exec(context.Background(), `UPDATE readmodel_conversation_coverage
 SET covered_to=date_trunc('day',statement_timestamp(),'UTC') WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(context.Background(), `DELETE FROM readmodel_conversation_correlations WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	assertConversationDirectoryMatchesSource(t, p, keys)
}

func TestReadmodelConversationMinimumIndexDefinitionCannotDrift(t *testing.T) {
	p, _ := newConversationDirectoryFixture(t)
	ctx := context.Background()
	for _, definition := range []string{
		`(organization_id,device_id,source,tool,provider,correlation_id,bucket_start,conversation_id)`,
		`(organization_id,device_id,source,tool,provider,correlation_id,conversation_id COLLATE "C",bucket_start)`,
		`(organization_id,device_id,source,tool,provider,correlation_id,conversation_id text_pattern_ops,bucket_start)`,
	} {
		t.Run(definition, func(t *testing.T) {
			tx, err := p.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			if _, err = tx.Exec(ctx, `DROP INDEX public.readmodel_conversation_correlations_minimum;
 CREATE INDEX readmodel_conversation_correlations_minimum ON public.readmodel_conversation_correlations `+definition); err != nil {
				t.Fatal(err)
			}
			err = initializeConversationDirectory(ctx, tx, p.a.config.RuntimeRole, "milvago_projector")
			if err == nil || err.Error() != "private conversation directory index has an incompatible definition" {
				t.Fatal("migration accepted an incompatible minimum index", err)
			}
		})
	}
}

func TestReadmodelConversationMinimumHandlesDuplicateAndNullKeys(t *testing.T) {
	p, pool := newConversationDirectoryFixture(t)
	at := time.Now().UTC().Truncate(time.Hour).Add(-48 * time.Hour)
	seedConversationDirectory(t, p, at, 1, "shared", "thread-b")
	seedConversationDirectory(t, p, at.Add(time.Minute), 2, "shared", "thread-a")
	drainFixtureConversationDirectory(t, p, pool)
	certifyFixtureConversationDirectory(t, p)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var count int
	var key, value string
	err = tx.QueryRow(ctx, `SELECT count(*) OVER(),correlation_id,conversation_id
 FROM public.read_conversation_correlations($1,$2,'browser','chrome','synthetic-conversation.example.invalid',
 ARRAY[NULL,'shared','shared','missing']::text[])`, p.org, p.device).Scan(&count, &key, &value)
	if err != nil || count != 1 || key != "shared" || value != "thread-a" {
		t.Fatal("duplicate or null directory keys changed exact minimum semantics", count, key, value, err)
	}
}

func TestReadmodelConversationPublicationFailureCannotAcknowledgePresenceAlone(t *testing.T) {
	p, pool := newConversationDirectoryFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-48 * time.Hour)
	seedConversationDirectory(t, p, at, 1, "shared", "thread-b")
	seedPresenceReadmodel(t, p, at.Add(time.Minute), 901, "synthetic-conversation.example.invalid", "observed", "presence")
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_refuse_conversation_model() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN RAISE EXCEPTION 'synthetic conversation model failure'; END $f$;
 CREATE TRIGGER synthetic_refuse_conversation_model BEFORE INSERT ON readmodel_conversation_correlations FOR EACH ROW EXECUTE FUNCTION public.synthetic_refuse_conversation_model()`); err != nil {
		t.Fatal(err)
	}
	pass, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildShadowBuckets)
	if err == nil || pass.Deferred != 1 || pass.Published != 0 {
		t.Fatal("correlation failure did not retain the whole shadow publication", pass, err)
	}
	var presence, correlations, pending int
	if err = p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM readmodel_presence_hours WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3),
 (SELECT count(*) FROM readmodel_conversation_correlations WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3),
 (SELECT count(*) FROM readmodel_work WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3 AND attempts>0)`, p.org, p.device, at).Scan(&presence, &correlations, &pending); err != nil || presence != 0 || correlations != 0 || pending != 1 {
		t.Fatal("failed multi-model publication committed a partial result or lost its marker", presence, correlations, pending, err)
	}
	if _, err = p.admin.Exec(ctx, `DROP TRIGGER synthetic_refuse_conversation_model ON readmodel_conversation_correlations;
 DROP FUNCTION public.synthetic_refuse_conversation_model()`); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE readmodel_work SET available_at=clock_timestamp() WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	pass, err = processReadmodelBatch(ctx, pool, p.org, 64, rebuildShadowBuckets)
	if err != nil || pass.Published != 1 || pass.Deferred != 0 {
		t.Fatal("combined publication could not resume after its failed component", pass, err)
	}
	certifyFixtureConversationDirectory(t, p)
	assertConversationDirectoryMatchesSource(t, p, []string{"shared"})
}

func TestReadmodelConversationCertifiedDirectoryDoesNotReadCleanSourceDays(t *testing.T) {
	p, pool := newConversationDirectoryFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-48 * time.Hour)
	seedConversationDirectory(t, p, at, 1, "shared", "thread-b")
	drainFixtureConversationDirectory(t, p, pool)
	certifyFixtureConversationDirectory(t, p)
	var schema, relation string
	if err := p.admin.QueryRow(ctx, `SELECT n.nspname,c.relname FROM shadow_events e
 JOIN pg_class c ON c.oid=e.tableoid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE e.organization_id=$1 AND e.device_id=$2 AND e.occurred_at=$3 AND e.id='d7500000-0000-4000-8000-000000000001'`, p.org, p.device, at).Scan(&schema, &relation); err != nil {
		t.Fatal(err)
	}
	holder, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `LOCK TABLE ONLY `+pgx.Identifier{schema, relation}.Sanitize()+` IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var key, value string
	if err = tx.QueryRow(ctx, `SELECT * FROM public.read_conversation_correlations($1,$2,'browser','chrome','synthetic-conversation.example.invalid',ARRAY['shared'])`, p.org, p.device).Scan(&key, &value); err != nil || key != "shared" || value != "thread-b" {
		t.Fatal("certified clean correlation touched the locked temporal source", key, value, err)
	}
	_, err = tx.Exec(ctx, `SELECT id FROM shadow_event_metadata WHERE organization_id=$1 AND device_id=$2 AND occurred_at=$3`, p.org, p.device, at)
	var blocked *pgconn.PgError
	if !errors.As(err, &blocked) || blocked.Code != "55P03" {
		t.Fatal("negative control did not establish that the source day was unavailable", err)
	}
}

func TestReadmodelConversationDirectoryKeepsPrincipalAndTenantBoundaries(t *testing.T) {
	p, pool := newConversationDirectoryFixture(t)
	ctx := context.Background()
	for _, attempt := range []struct {
		pool  *pgxpool.Pool
		query string
		args  []any
		code  string
	}{
		{pool, `SELECT * FROM public.read_conversation_correlations($1,$2,'browser','chrome','synthetic-conversation.example.invalid',ARRAY['shared'])`, []any{p.org, p.device}, "42501"},
		{p.a.db, `SELECT public.rebuild_conversation_correlations($1,ARRAY[$2::uuid],ARRAY[date_trunc('hour',statement_timestamp())])`, []any{p.org, p.device}, "42501"},
		{p.a.db, `SELECT * FROM public.readmodel_conversation_correlations`, nil, "42501"},
		{pool, `SELECT conversation_id FROM public.readmodel_conversation_correlations`, nil, "42501"},
		{p.a.db, `SELECT * FROM public.readmodel_conversation_coverage`, nil, "42501"},
		{p.a.db, `SELECT public.certify_conversation_coverage($1)`, []any{p.org}, "42501"},
		{pool, `SELECT public.certify_conversation_coverage('d7600000-0000-4000-8000-000000000099')`, nil, "42501"},
		{p.a.db, `SELECT * FROM public.read_conversation_correlations('d7600000-0000-4000-8000-000000000099',$1,'browser','chrome','synthetic-conversation.example.invalid',ARRAY['shared'])`, []any{p.device}, "42501"},
		{p.a.db, `SELECT * FROM public.read_conversation_correlations($1,$2,'browser','chrome','synthetic-conversation.example.invalid',array_fill('shared'::text,ARRAY[257]))`, []any{p.org, p.device}, "22023"},
		{p.a.db, `SELECT * FROM public.read_conversation_correlations($1,$2,'browser','chrome','synthetic-conversation.example.invalid',array_fill('shared'::text,ARRAY[1,1]))`, []any{p.org, p.device}, "22023"},
		{pool, `SELECT public.rebuild_conversation_correlations($1,ARRAY[$2::uuid,$2::uuid],ARRAY[date_trunc('hour',statement_timestamp()),date_trunc('hour',statement_timestamp())])`, []any{p.org, p.device}, "22023"},
	} {
		tx, err := tenantTx(ctx, attempt.pool, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, attempt.query, attempt.args...)
		rollbackReadmodelWork(tx)
		var denied *pgconn.PgError
		if !errors.As(err, &denied) || denied.Code != attempt.code {
			t.Fatal("conversation directory accepted an excessive or malformed authority", attempt.code, err)
		}
	}
	if _, err := p.a.db.Exec(ctx, `SELECT * FROM public.read_conversation_correlations($1,$2,'browser','chrome','synthetic-conversation.example.invalid',ARRAY['shared'])`, p.org, p.device); err == nil {
		t.Fatal("conversation directory accepted a missing transaction-local tenant")
	}
}

func TestReadmodelConversationBackfillCertifiesOnlyCompleteRetainedHistory(t *testing.T) {
	p, pool := newConversationDirectoryFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	var today time.Time
	if err := p.admin.QueryRow(ctx, `SELECT date_trunc('day',statement_timestamp(),'UTC')`).Scan(&today); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=7 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	seedConversationDirectory(t, p, today.Add(-20*24*time.Hour+time.Hour), 1, "shared", "thread-a")
	seedConversationDirectory(t, p, today.Add(-2*24*time.Hour+time.Hour), 2, "shared", "thread-b")
	seedConversationDirectory(t, p, today.Add(-2*24*time.Hour+2*time.Hour), 3, "other", "thread-c")
	var expectedHours int64
	if err := p.admin.QueryRow(ctx, `SELECT count(DISTINCT (device_id,date_trunc('hour',occurred_at,'UTC')))
 FROM shadow_events WHERE organization_id=$1`, p.org).Scan(&expectedHours); err != nil || expectedHours < 3 {
		t.Fatal("conversation upgrade fixture lacks its declared source hours", expectedHours, err)
	}
	// Model an upgrade: retained source predates installation of the outbox.
	if _, err := p.admin.Exec(ctx, `DELETE FROM readmodel_work WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err := certifyConversationCoverage(ctx, pool, p.org); err != nil {
		t.Fatal(err)
	}
	var certified bool
	if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM readmodel_conversation_coverage WHERE organization_id=$1)`, p.org).Scan(&certified); err != nil || certified {
		t.Fatal("missing coverage was certified", certified, err)
	}
	completed, queued := 0, int64(0)
	for range maxDataRetentionDays*3 + 10 {
		day, err := nextConversationBackfillDay(ctx, pool, p.org)
		if errors.Is(err, pgx.ErrNoRows) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		pass, err := conversationBackfillBatch(ctx, pool, p.org, day, 1)
		if err != nil || pass.Roots > 1 || pass.Queued > 24 {
			t.Fatal("conversation coverage exceeded its bounded device/hour batch", pass, err)
		}
		queued += pass.Queued
		if pass.Completed {
			completed++
		}
	}
	if completed != maxDataRetentionDays+2 || queued != expectedHours {
		t.Fatal("conversation coverage omitted retained history, future admission or source hours", completed, queued)
	}
	var presenceDays int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_backfills WHERE organization_id=$1
 AND model='presence_v2' AND completed AND enumeration='device_hours_v1'`, p.org).Scan(&presenceDays); err != nil || presenceDays != completed {
		t.Fatal("all-shadow coverage did not atomically certify its presence source hours", presenceDays, completed, err)
	}
	if err := certifyConversationCoverage(ctx, pool, p.org); err != nil {
		t.Fatal(err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT covered_from=$2::timestamptz-1095*interval '24 hours'
 AND covered_to=$2::timestamptz+interval '48 hours' FROM readmodel_conversation_coverage WHERE organization_id=$1`, p.org, today).Scan(&certified); err != nil || !certified {
		t.Fatal("completed production cursors did not certify the whole retained history", certified, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT covered_from=$2::timestamptz-1095*interval '24 hours'
 AND covered_to=$2::timestamptz+interval '48 hours' FROM readmodel_chronology_coverage WHERE organization_id=$1`, p.org, today).Scan(&certified); err != nil || !certified {
		t.Fatal("new completed cursors did not atomically certify chronology", certified, err)
	}
	// Certification may precede draining. Every queued day must remain exact.
	if values := assertConversationDirectoryMatchesSource(t, p, []string{"shared", "other"}); values["shared"] != "thread-b" {
		t.Fatal("physical backfill made a logically expired link visible", values)
	}
	drainFixtureConversationDirectory(t, p, pool)
	assertConversationDirectoryMatchesSource(t, p, []string{"shared", "other"})
	var rows int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_conversation_correlations WHERE organization_id=$1`, p.org).Scan(&rows); err != nil || rows != 3 {
		t.Fatal("source-only upgrade did not rebuild its private directory", rows, err)
	}
	if _, err := pool.Exec(ctx, `SELECT correlation_id,conversation_id FROM shadow_events`); err == nil {
		t.Fatal("backfill received opaque source identifier privileges")
	}
}

func TestReadmodelConversationPhysicalRetirementIsBoundedAndAudited(t *testing.T) {
	p, pool := newConversationDirectoryFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	day := now.AddDate(0, 0, -maxDataRetentionDays-1).Truncate(24 * time.Hour)
	seedConversationDirectory(t, p, day.Add(time.Hour), 1, "retired", "thread-a")
	if _, err := p.admin.Exec(ctx, `INSERT INTO readmodel_conversation_correlations
 SELECT $1,$2,$3,'browser','chrome','synthetic-conversation.example.invalid','synthetic-'||n::text,'thread-a'
 FROM generate_series(1,5001) input(n)`, p.org, p.device, day); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO readmodel_conversation_starts
 (organization_id,device_id,bucket_start,source,tool,provider,initial_key,first_at,has_messages)
 SELECT $1,$2,$3,'browser','chrome','chatgpt.com','corr:synthetic-retired-'||n::text,$3,true
 FROM generate_series(1,5001) input(n)`, p.org, p.device, day); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO readmodel_backfills(organization_id,model,day,completed,enumeration)
 VALUES($1,'conversation_corr_v1',$2,true,'device_hours_v1')`, p.org, day); err != nil {
		t.Fatal(err)
	}
	holder, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `SELECT 1 FROM readmodel_backfills WHERE organization_id=$1
 AND model='conversation_corr_v1' AND day=$2 FOR UPDATE`, p.org, day); err != nil {
		t.Fatal(err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "shadow_events", day, now.AddDate(0, 0, -maxDataRetentionDays)); err != nil || done {
		t.Fatal("retirement stole the active conversation coverage checkpoint", done, err)
	}
	rollbackReadmodelWork(holder)
	if _, err = p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_refuse_conversation_retirement() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN IF NEW.action='retention.purge' THEN RAISE EXCEPTION 'synthetic audit failure'; END IF; RETURN NEW; END $f$;
 CREATE TRIGGER synthetic_refuse_conversation_retirement BEFORE INSERT ON audit FOR EACH ROW EXECUTE FUNCTION public.synthetic_refuse_conversation_retirement()`); err != nil {
		t.Fatal(err)
	}
	if _, err = retireFactGroupDay(ctx, p.admin, "shadow_events", day, now.AddDate(0, 0, -maxDataRetentionDays)); err == nil {
		t.Fatal("conversation retirement bypassed its atomic audit")
	}
	var remaining int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_conversation_correlations WHERE organization_id=$1`, p.org).Scan(&remaining); err != nil || remaining != 5001 {
		t.Fatal("failed audit committed a partial conversation purge", remaining, err)
	}
	var starts int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_conversation_starts WHERE organization_id=$1`, p.org).Scan(&starts); err != nil || starts != 5001 {
		t.Fatal("failed audit committed a partial chronology purge", starts, err)
	}
	if _, err = p.admin.Exec(ctx, `DROP TRIGGER synthetic_refuse_conversation_retirement ON audit;
 DROP FUNCTION public.synthetic_refuse_conversation_retirement()`); err != nil {
		t.Fatal(err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "shadow_events", day, now.AddDate(0, 0, -maxDataRetentionDays)); err != nil || done {
		t.Fatal("conversation retirement exceeded its committed 5000-row bound", done, err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_conversation_correlations WHERE organization_id=$1`, p.org).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatal("conversation retirement lost its restart checkpoint", remaining, err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "shadow_events", day, now.AddDate(0, 0, -maxDataRetentionDays)); err != nil || done {
		t.Fatal("conversation and chronology retirement exceeded their shared bound", done, err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_conversation_starts WHERE organization_id=$1`, p.org).Scan(&starts); err != nil || starts != 2 {
		t.Fatal("shared retirement did not retain its last two chronology rows", starts, err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "shadow_events", day, now.AddDate(0, 0, -maxDataRetentionDays)); err != nil || !done {
		t.Fatal("conversation retirement could not finish its final bounded batch", done, err)
	}
	var source, checkpoints, receipts int
	if err = p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM readmodel_conversation_correlations WHERE organization_id=$1),
 (SELECT count(*) FROM shadow_events WHERE organization_id=$1 AND id='d7500000-0000-4000-8000-000000000001'),
 (SELECT count(*) FROM readmodel_backfills WHERE organization_id=$1 AND model='conversation_corr_v1'),
 (SELECT count(*) FROM event_registry WHERE organization_id=$1 AND event_id='d7500000-0000-4000-8000-000000000001')`, p.org).Scan(&remaining, &source, &checkpoints, &receipts); err != nil || remaining != 0 || source != 0 || checkpoints != 0 || receipts != 1 {
		t.Fatal("physical retirement left conversation metadata or removed replay protection", remaining, source, checkpoints, receipts, err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_conversation_starts WHERE organization_id=$1`, p.org).Scan(&starts); err != nil || starts != 0 {
		t.Fatal("physical retirement retained private chronology", starts, err)
	}
}
