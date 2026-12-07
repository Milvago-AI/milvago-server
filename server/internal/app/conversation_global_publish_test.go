package app

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newConversationGlobalPublishFixture(t *testing.T) *projectionFixture {
	t.Helper()
	p, _ := newConversationGlobalPublishPoolFixture(t)
	return p
}

func newConversationGlobalPublishPoolFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newConversationGlobalCanonicalStatePoolFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationGlobalPublish(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := p.admin.Exec(ctx, `DROP FUNCTION IF EXISTS public.rebuild_conversation_globals(uuid,uuid[],timestamptz[]),public.rebuild_conversation_hours_retained_core(uuid,uuid[],timestamptz[])`); err != nil {
			t.Error(err)
		}
	})
	return p, pool
}

func seedGlobalSource(t *testing.T, p *projectionFixture, tx pgx.Tx, number int, at time.Time, kind, correlation, conversation string) {
	t.Helper()
	if _, err := tx.Exec(context.Background(), `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector,correlation_id,conversation_id)
 VALUES($1,$2,$3,$4,$5,'chatgpt.com','browser','chrome','observed',1,1,'unknown','conversation',$6,$7)`, p.org, p.device, fmt.Sprintf("d7820000-0000-4000-8000-%012d", number), at, kind, correlation, conversation); err != nil {
		t.Fatal(err)
	}
}

func publishGlobalSource(t *testing.T, p *projectionFixture, tx pgx.Tx, hours ...time.Time) {
	t.Helper()
	devices := make([]string, len(hours))
	for n := range devices {
		devices[n] = p.device
	}
	if _, err := tx.Exec(context.Background(), `SELECT public.rebuild_conversation_globals($1,$2,$3)`, p.org, devices, hours); err != nil {
		t.Fatal(err)
	}
}

func assertGlobalSourceOracle(t *testing.T, p *projectionFixture, tx pgx.Tx, side int16, exclude *time.Time) {
	t.Helper()
	var mismatch int
	if err := tx.QueryRow(context.Background(), `WITH source AS MATERIALIZED (
 SELECT * FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND source='browser' AND provider='chatgpt.com'
 AND ($4::timestamptz IS NULL OR occurred_at<$4 OR occurred_at>=$4+interval '24 hours')
 ), correlations AS (
 SELECT correlation_id,min(conversation_id) AS conversation_id FROM source WHERE correlation_id<>'' AND conversation_id<>'' GROUP BY correlation_id
 ), heads AS (
 SELECT CASE WHEN conversation_id<>'' THEN 'conv:'||conversation_id WHEN correlation_id<>'' THEN 'corr:'||correlation_id ELSE 'event:'||id::text END AS initial_key,
 date_trunc('hour',occurred_at,'UTC') AS hour,min(occurred_at) AS first_at,bool_or(kind IN ('prompt','response')) AS messages
 FROM source WHERE NOT(kind='navigation' AND conversation_id='' AND correlation_id='') GROUP BY 1,2
 ), expected AS (
 SELECT h.initial_key,CASE WHEN h.initial_key LIKE 'corr:%' THEN coalesce('conv:'||c.conversation_id,h.initial_key) ELSE h.initial_key END AS normalized_key,
 min(h.first_at) AS first_at,count(*)::bigint AS head_count,count(*) FILTER(WHERE h.messages)::bigint AS message_head_count
 FROM heads h LEFT JOIN correlations c ON h.initial_key='corr:'||c.correlation_id GROUP BY 1,2
 ), actual AS (
 SELECT initial_key,normalized_key,first_at,head_count,message_head_count FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND device_id=$2 AND staged_generation IS NULL AND head_count>0
 UNION ALL SELECT s.initial_key,s.normalized_key,s.first_at,s.head_count,s.message_head_count FROM public.readmodel_conversation_raw_stage s
 JOIN public.readmodel_conversation_raw b USING(organization_id,device_id,source,tool,provider,initial_key)
 WHERE s.organization_id=$1 AND s.device_id=$2 AND s.generation=b.staged_generation AND s.side=$3 AND s.head_count>0
 ) SELECT count(*) FROM expected e FULL JOIN actual a USING(initial_key)
 WHERE e.initial_key IS NULL OR a.initial_key IS NULL OR (e.normalized_key,e.first_at,e.head_count,e.message_head_count) IS DISTINCT FROM (a.normalized_key,a.first_at,a.head_count,a.message_head_count)`, p.org, p.device, side, exclude).Scan(&mismatch); err != nil || mismatch != 0 {
		t.Fatal("source-derived raw state differs from independent retained-fact oracle", mismatch, err)
	}
	assertCanonicalMatchesRawMembers(t, p, tx, side)
}

func TestConversationGlobalPublishTracksSourceChangesAndCorrelationOnlyMoves(t *testing.T) {
	p := newConversationGlobalPublishFixture(t)
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-72 * time.Hour).Add(8 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	tx := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, tx, 1, at.Add(time.Minute), "prompt", "synthetic-source-link", "")
	seedGlobalSource(t, p, tx, 2, at.Add(2*time.Minute), "navigation", "", "")
	seedGlobalSource(t, p, tx, 3, at.Add(3*time.Minute), "response", "", "")
	publishGlobalSource(t, p, tx, at)
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	seedGlobalSource(t, p, tx, 4, at.Add(time.Hour+time.Minute), "response", "synthetic-source-link", "synthetic-z")
	publishGlobalSource(t, p, tx, at.Add(time.Hour))
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	if _, err := tx.Exec(context.Background(), `UPDATE public.shadow_events SET conversation_id='synthetic-a' WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000004'`, p.org); err != nil {
		t.Fatal(err)
	}
	publishGlobalSource(t, p, tx, at.Add(time.Hour))
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	publishGlobalSource(t, p, tx, at, at.Add(time.Hour))
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	if _, err := tx.Exec(context.Background(), `DELETE FROM public.shadow_events WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000001'`, p.org); err != nil {
		t.Fatal(err)
	}
	publishGlobalSource(t, p, tx, at)
	assertGlobalSourceOracle(t, p, tx, 0, nil)
}

func TestConversationGlobalPublishBootstrapsUnchangedHourlySummariesOnce(t *testing.T) {
	p := newConversationGlobalPublishFixture(t)
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-72 * time.Hour).Add(8 * time.Hour)
	for n := 0; n < 3; n++ {
		prepareFixtureFactDay(t, p.admin, at.Add(time.Duration(n)*24*time.Hour))
	}
	tx := beginConversationRawStateWork(t, p)
	for n := 0; n < 3; n++ {
		hour := at.Add(time.Duration(n) * 24 * time.Hour)
		seedGlobalSource(t, p, tx, n+1, hour.Add(time.Minute), "prompt", "synthetic-upgrade-link", "")
		if _, err := tx.Exec(context.Background(), `SELECT public.rebuild_conversation_correlations($1,ARRAY[$2::uuid],ARRAY[$3::timestamptz])`, p.org, p.device, hour); err != nil {
			t.Fatal(err)
		}
	}
	publishGlobalSource(t, p, tx, at.Add(24*time.Hour))
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	publishGlobalSource(t, p, tx, at.Add(24*time.Hour))
	assertGlobalSourceOracle(t, p, tx, 0, nil)
}

func TestConversationGlobalPublishPreservesActuallyRetainedDayBeyondAdmissionHorizon(t *testing.T) {
	p := newConversationGlobalPublishFixture(t)
	at := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096).Add(8 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	tx := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, tx, 1, at.Add(time.Minute), "prompt", "synthetic-retained-grace", "")
	publishGlobalSource(t, p, tx, at)
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	var heads int
	if err := tx.QueryRow(context.Background(), `SELECT count(*) FROM public.readmodel_conversation_starts WHERE organization_id=$1 AND bucket_start=$2`, p.org, at).Scan(&heads); err != nil || heads != 1 {
		t.Fatal("publisher discarded a surviving physical day before retirement", heads, err)
	}
}

func TestConversationGlobalPublishRetiringDayDoesNotSubtractTwiceOrResurrect(t *testing.T) {
	p := newConversationGlobalPublishFixture(t)
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(-72 * time.Hour)
	at := day.Add(8 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	prepareFixtureFactDay(t, p.admin, at.Add(24*time.Hour))
	tx := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, tx, 1, at.Add(time.Minute), "prompt", "synthetic-retire-link", "")
	seedGlobalSource(t, p, tx, 2, at.Add(24*time.Hour+time.Minute), "response", "synthetic-retire-link", "")
	publishGlobalSource(t, p, tx, at)
	publishGlobalSource(t, p, tx, at.Add(24*time.Hour))
	if _, err := tx.Exec(context.Background(), `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',$2)`, p.org, day); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 2; n++ {
		publishGlobalSource(t, p, tx, at)
		assertGlobalSourceOracle(t, p, tx, 0, nil)
		assertGlobalSourceOracle(t, p, tx, 1, &day)
	}
	if _, err := tx.Exec(context.Background(), `UPDATE public.readmodel_conversation_global_epoch SET phase='committed' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	publishGlobalSource(t, p, tx, at)
	publishGlobalSource(t, p, tx, at.Add(24*time.Hour))
	assertGlobalSourceOracle(t, p, tx, 1, &day)
	seedGlobalSource(t, p, tx, 3, at.Add(25*time.Hour+time.Minute), "response", "synthetic-retire-link", "synthetic-post-drop-conversation")
	publishGlobalSource(t, p, tx, at.Add(25*time.Hour))
	assertGlobalSourceOracle(t, p, tx, 1, &day)
	// Fold the positive raw version and remove its now-empty staged group. The
	// residual retired hourly heads remain deliberately present during this check.
	if _, err := tx.Exec(context.Background(), `DELETE FROM public.readmodel_conversation_global b USING public.readmodel_conversation_global_stage s
 WHERE b.organization_id=$1 AND (b.organization_id,b.device_id,b.source,b.tool,b.provider,b.initial_key,b.staged_generation)=
 (s.organization_id,s.device_id,s.source,s.tool,s.provider,s.initial_key,s.generation) AND s.side=1 AND s.raw_count=0`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(context.Background(), `UPDATE public.readmodel_conversation_raw b SET normalized_key=s.normalized_key,first_at=s.first_at,
 head_count=s.head_count,message_head_count=s.message_head_count,staged_generation=NULL FROM public.readmodel_conversation_raw_stage s
 WHERE b.organization_id=$1 AND (b.organization_id,b.device_id,b.source,b.tool,b.provider,b.initial_key,b.staged_generation)=
 (s.organization_id,s.device_id,s.source,s.tool,s.provider,s.initial_key,s.generation) AND s.side=1 AND s.head_count>0`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(context.Background(), `DELETE FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 2; n++ {
		publishGlobalSource(t, p, tx, at.Add(24*time.Hour), at.Add(25*time.Hour))
		assertGlobalSourceOracle(t, p, tx, 1, &day)
	}
	var stages int
	if err := tx.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1)+
 (SELECT count(*) FROM public.readmodel_conversation_global_stage WHERE organization_id=$1)`, p.org).Scan(&stages); err != nil || stages != 0 {
		t.Fatal("source publisher restaged folded keys or subtracted stale retired heads twice", stages, err)
	}
}

func TestConversationGlobalPublishRedactsLateHourlyFailureAndRollsBackAllModels(t *testing.T) {
	p := newConversationGlobalPublishFixture(t)
	at := time.Now().UTC().Truncate(time.Hour).Add(-24 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	tx := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, tx, 1, at.Add(time.Minute), "prompt", "synthetic-late-publish", "")
	ctx := context.Background()
	if _, err := tx.Exec(ctx, `CREATE FUNCTION public.synthetic_hours_fail() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'synthetic private hourly key'; END $f$;
 CREATE TRIGGER synthetic_hours_fail AFTER INSERT ON public.readmodel_conversation_starts FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_hours_fail(); SAVEPOINT synthetic_hours_retry`); err != nil {
		t.Fatal(err)
	}
	_, err := tx.Exec(ctx, `SELECT public.rebuild_conversation_globals($1,ARRAY[$2::uuid],ARRAY[$3::timestamptz])`, p.org, p.device, at)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "P0001" || failure.Message != "private global conversation source publication failed" {
		t.Fatal("late hourly failure escaped its error boundary", err)
	}
	if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_hours_retry; RELEASE SAVEPOINT synthetic_hours_retry`); err != nil {
		t.Fatal(err)
	}
	var remaining int
	if err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_conversation_raw WHERE organization_id=$1)+(SELECT count(*) FROM public.readmodel_conversation_global WHERE organization_id=$1)+(SELECT count(*) FROM public.readmodel_conversation_starts WHERE organization_id=$1)`, p.org).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatal("late hourly failure left partially published models", remaining, err)
	}
	if _, err = tx.Exec(ctx, `DROP TRIGGER synthetic_hours_fail ON public.readmodel_conversation_starts; DROP FUNCTION public.synthetic_hours_fail()`); err != nil {
		t.Fatal(err)
	}
	publishGlobalSource(t, p, tx, at)
	assertGlobalSourceOracle(t, p, tx, 0, nil)
}

func TestConversationGlobalPublishConsumesWideSourceAndSharedCanonicalChunks(t *testing.T) {
	p := newConversationGlobalPublishFixture(t)
	at := time.Now().UTC().Truncate(time.Hour).Add(-24 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	if _, err := tx.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector,correlation_id,conversation_id)
 SELECT $1,$2,('d7830000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$3::timestamptz+(n%3000)*interval '1 second',
 'prompt','chatgpt.com','browser','chrome','observed',1,1,'unknown','conversation','synthetic-wide-source-'||n,'' FROM generate_series(1,4096) n`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	publishGlobalSource(t, p, tx, at)
	elapsed := time.Since(start)
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	var writingXids int
	if err := tx.QueryRow(ctx, `SELECT count(DISTINCT writer) FROM (
 SELECT xmin::text AS writer FROM public.readmodel_conversation_raw WHERE organization_id=$1
 UNION ALL SELECT xmin::text FROM public.readmodel_conversation_global WHERE organization_id=$1
 UNION ALL SELECT xmin::text FROM public.readmodel_conversation_starts WHERE organization_id=$1) writes`, p.org).Scan(&writingXids); err != nil || writingXids != 1 {
		t.Fatal("source publication assigned different writing subtransactions to chunks or hourly models", writingXids, err)
	}
	t.Logf("global_source_unique_raw=4096 chunks_minimum=64 writing_xids=%d publish_elapsed=%s warm_single_scope_not_fleet_capacity=true", writingXids, elapsed)
	// Correlation-only changes reassign all prior raw members across chunk boundaries.
	if _, err := tx.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector,correlation_id,conversation_id)
 SELECT $1,$2,('d7840000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$3::timestamptz+(n%3000)*interval '1 second',
 'response','chatgpt.com','browser','chrome','observed',1,1,'unknown','conversation','synthetic-wide-source-'||n,'synthetic-wide-shared' FROM generate_series(1,4096) n`, p.org, p.device, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	publishGlobalSource(t, p, tx, at.Add(time.Hour))
	elapsed = time.Since(start)
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	got := assertCanonicalMatchesRawMembers(t, p, tx, 0)
	if len(got) != 1 || got["conv:synthetic-wide-shared"].raw != 4097 {
		t.Fatal("wide source lost shared members across private chunks", got)
	}
	t.Logf("global_source_shared_raw=4097 publish_elapsed=%s warm_single_scope_not_fleet_capacity=true", elapsed)
	day := at.UTC().Truncate(24 * time.Hour)
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',$2)`, p.org, day); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	publishGlobalSource(t, p, tx, at, at.Add(time.Hour))
	elapsed = time.Since(start)
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	assertGlobalSourceOracle(t, p, tx, 1, &day)
	t.Logf("global_source_retirement_raw=4097 publish_elapsed=%s warm_single_scope_not_fleet_capacity=true", elapsed)
}

func TestConversationGlobalPublishRetiringDayCountsEveryUTCHourAndKeepsAdjacentDays(t *testing.T) {
	p := newConversationGlobalPublishFixture(t)
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(-48 * time.Hour)
	for _, at := range []time.Time{day.Add(-24 * time.Hour), day, day.Add(24 * time.Hour)} {
		prepareFixtureFactDay(t, p.admin, at)
	}
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	previous, next := day.Add(-time.Hour), day.Add(24*time.Hour)
	seedGlobalSource(t, p, tx, 1, previous.Add(5*time.Minute), "prompt", "", "synthetic-whole-day")
	seedGlobalSource(t, p, tx, 2, next.Add(5*time.Minute), "response", "", "synthetic-whole-day")
	publishGlobalSource(t, p, tx, previous)
	publishGlobalSource(t, p, tx, next)
	hours := make([]time.Time, 24)
	for n := range hours {
		hours[n] = day.Add(time.Duration(n) * time.Hour)
		kind := "navigation"
		if n%2 == 0 {
			kind = "prompt"
		}
		seedGlobalSource(t, p, tx, n+3, hours[n].Add(5*time.Minute), kind, "", "synthetic-whole-day")
	}
	publishGlobalSource(t, p, tx, hours...)
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',$2)`, p.org, day); err != nil {
		t.Fatal(err)
	}
	publishGlobalSource(t, p, tx, hours...)
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	assertGlobalSourceOracle(t, p, tx, 1, &day)
	var heads, messages int
	if err := tx.QueryRow(ctx, `SELECT head_count,message_head_count FROM public.readmodel_conversation_raw_stage
 WHERE organization_id=$1 AND device_id=$2 AND initial_key='conv:synthetic-whole-day' AND generation=17 AND side=1`, p.org, p.device).Scan(&heads, &messages); err != nil || heads != 2 || messages != 2 {
		t.Fatal("retiring day lost an edge hour or consumed an adjacent day", heads, messages, err)
	}
}

func TestConversationGlobalPublishRefusesUntrustedRolesScopesAndIncompleteCoordination(t *testing.T) {
	p, projector := newConversationGlobalPublishPoolFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour)
	tx := beginConversationRawStateWork(t, p)
	check := func(query, code string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, `SAVEPOINT synthetic_source_invalid`); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Exec(ctx, query, args...)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code {
			t.Fatal("unexpected private source rejection", code, err)
		}
		if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_source_invalid; RELEASE SAVEPOINT synthetic_source_invalid`); err != nil {
			t.Fatal(err)
		}
	}
	check(`SELECT public.rebuild_conversation_globals($1,ARRAY[$2::uuid,$2::uuid],ARRAY[$3::timestamptz,$3::timestamptz])`, "22023", p.org, p.device, at)
	check(`SELECT public.rebuild_conversation_globals($1,ARRAY[ARRAY[$2::uuid]],ARRAY[$3::timestamptz])`, "22023", p.org, p.device, at)
	check(`SELECT public.rebuild_conversation_globals($1,ARRAY[$2::uuid],ARRAY['infinity'::timestamptz])`, "22023", p.org, p.device)
	check(`SELECT public.rebuild_conversation_globals($1,ARRAY['00000000-0000-4000-8000-000000000001'::uuid],ARRAY[$2::timestamptz])`, "55000", p.org, at)
	check(`SELECT public.rebuild_conversation_globals('00000000-0000-4000-8000-000000000001'::uuid,ARRAY[$1::uuid],ARRAY[$2::timestamptz])`, "42501", p.device, at)
	for _, pool := range []*pgxpool.Pool{p.a.db, projector} {
		for _, entry := range []string{"rebuild_conversation_globals", "rebuild_conversation_hours_retained_core"} {
			principal, err := tenantTx(ctx, pool, p.org)
			if err != nil {
				t.Fatal(err)
			}
			_, err = principal.Exec(ctx, `SELECT public.`+entry+`($1,ARRAY[$2::uuid],ARRAY[$3::timestamptz])`, p.org, p.device, at)
			rollbackReadmodelWork(principal)
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != "42501" {
				t.Fatal("private source publisher became executable by a runtime principal", entry, err)
			}
		}
	}
	if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.rebuild_conversation_globals(uuid,uuid[],timestamptz[]) TO pg_read_all_stats`); err != nil {
		t.Fatal(err)
	}
	if err := initializeConversationGlobalPublish(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("source initializer certified unexpected execution authority")
	}
}

func TestConversationGlobalPublishExistingKeyDoesNotRecountThreeYearsOfHeads(t *testing.T) {
	p := newConversationGlobalPublishFixture(t)
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(8 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_starts(organization_id,device_id,bucket_start,source,tool,provider,initial_key,first_at,has_messages)
 SELECT $1::uuid,$2::uuid,$3::timestamptz-n*interval '24 hours','browser','chrome','chatgpt.com','corr:synthetic-calendar-key',$3::timestamptz-n*interval '24 hours'+interval '1 minute',true FROM generate_series(0,1094) n
 UNION ALL SELECT $1::uuid,$2::uuid,$3::timestamptz-50*interval '24 hours','browser','chrome','chatgpt.com','conv:synthetic-unrelated-'||n,$3::timestamptz-50*interval '24 hours'+interval '1 minute',true FROM generate_series(1,20000) n`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	first := at.Add(-1094*24*time.Hour + time.Minute)
	applyConversationGlobalStates(t, p, tx, conversationRawInput(p, "corr:synthetic-calendar-key", "corr:synthetic-calendar-key", first, 1095, 1095))
	seedGlobalSource(t, p, tx, 1, at.Add(time.Minute), "prompt", "synthetic-calendar-key", "")
	reads := func() int64 {
		t.Helper()
		var count int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_stat_xact_user_tables
 WHERE relname LIKE 'readmodel_conversation_%'`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	for _, phase := range []string{"idle", "preparing"} {
		if phase == "preparing" {
			if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',$2)`, p.org, at.Add(-1094*24*time.Hour).UTC().Truncate(24*time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
		before := reads()
		start := time.Now()
		publishGlobalSource(t, p, tx, at)
		work := reads() - before
		if work > 512 {
			t.Fatal("publication recounted retained key history or walked unrelated scope", phase, work)
		}
		var heads int64
		if err := tx.QueryRow(ctx, `SELECT head_count FROM public.conversation_global_raw_rows($1,$2,'browser','chrome','chatgpt.com',ARRAY['corr:synthetic-calendar-key'])`, p.org, p.device).Scan(&heads); err != nil || heads != 1095 {
			t.Fatal("calendar publication changed retained count", heads, err)
		}
		if phase == "preparing" {
			if err := tx.QueryRow(ctx, `SELECT head_count FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1 AND side=1`, p.org).Scan(&heads); err != nil || heads != 1094 {
				t.Fatal("calendar retirement removed wrong number of hourly heads", heads, err)
			}
		}
		t.Logf("global_source_calendar_phase=%s retained_days=1095 unrelated_groups=20000 read_tuples=%d elapsed=%s logical_heads_not_physical_fact_history=true", phase, work, time.Since(start))
	}
}

func TestConversationGlobalPublishDoesNotReapplyUnchangedHourMembers(t *testing.T) {
	p := newConversationGlobalPublishFixture(t)
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-16 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	if _, err := tx.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector,correlation_id,conversation_id)
 SELECT $1,$2,('d7850000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$3::timestamptz+(n%3000)*interval '1 second',
 'prompt','chatgpt.com','browser','chrome','observed',1,1,'unknown','conversation','','synthetic-hour-member-'||n FROM generate_series(1,4096) n`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	publishGlobalSource(t, p, tx, at)
	stats := func() (int64, int64) {
		t.Helper()
		var reads, writes int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint,coalesce(sum(n_tup_ins+n_tup_upd+n_tup_del),0)::bigint
 FROM pg_stat_xact_user_tables WHERE relname LIKE 'readmodel_conversation_raw%' OR relname LIKE 'readmodel_conversation_global%'`).Scan(&reads, &writes); err != nil {
			t.Fatal(err)
		}
		return reads, writes
	}
	for _, changed := range []bool{false, true} {
		name := "synthetic-hour-member-1"
		if changed {
			name = "synthetic-hour-single-new"
		}
		seedGlobalSource(t, p, tx, 5000+map[bool]int{false: 0, true: 1}[changed], at.Add(55*time.Minute), "response", "", name)
		beforeReads, beforeWrites := stats()
		start := time.Now()
		publishGlobalSource(t, p, tx, at)
		afterReads, afterWrites := stats()
		work := afterReads - beforeReads
		wantWrites := int64(0)
		if changed {
			wantWrites = 2
		}
		if work > 8192 || afterWrites-beforeWrites != wantWrites {
			t.Fatal("publication reapplied unchanged global hour members", changed, work, afterWrites-beforeWrites)
		}
		t.Logf("global_source_existing_hour_members=4096 new_key=%t global_read_tuples=%d global_writes=%d publish_elapsed=%s warm_scope_only=true", changed, work, afterWrites-beforeWrites, time.Since(start))
		assertGlobalSourceOracle(t, p, tx, 0, nil)
	}
}
