package app

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newLegacyOverviewFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := initializeProductionReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	cfg := p.admin.Config().Copy()
	cfg.ConnConfig.User, cfg.ConnConfig.Password = "milvago_projector", "fixture-projector"
	cfg.MaxConns, cfg.MinConns = 2, 0
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return p, pool
}

func seedLegacyOverview(t *testing.T, p *projectionFixture, device string, at time.Time, count int) {
	t.Helper()
	ctx := context.Background()
	if err := prepareFactStorageDay(ctx, p.admin, "events", at); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.events(organization_id,device_id,id,occurred_at,provider,action,source,characters,labels)
 SELECT $1,$2,gen_random_uuid(),$3::timestamptz+n*interval '1 microsecond','synthetic-overview.example.invalid',
 CASE WHEN n%2=0 THEN 'blocked' ELSE 'observed' END,'browser',12,'[]'::jsonb FROM generate_series(1,$4::integer) n`, p.org, device, at, count); err != nil {
		t.Fatal(err)
	}
}

func drainLegacyOverview(t *testing.T, p *projectionFixture, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	for range 8 {
		if _, err := maintainLegacyOverview(ctx, pool, p.org); err != nil {
			t.Fatal("legacy coverage could not resume", err)
		}
	}
	for range 32 {
		if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_work SET queued_at=clock_timestamp()-interval '1 second',available_at=clock_timestamp()-interval '1 second'
   WHERE organization_id=$1 AND family='legacy'`, p.org); err != nil {
			t.Fatal(err)
		}
		pass, err := processLegacyOverviewBatch(ctx, pool, p.org)
		if err != nil || pass.Deferred != 0 {
			t.Fatal("legacy publication failed", pass, err)
		}
		if pass.Claimed == 0 {
			return
		}
	}
	t.Fatal("legacy queue did not drain within its finite fixture bound")
}

func assertLegacyOverviewExact(t *testing.T, p *projectionFixture, after, before time.Time) int64 {
	t.Helper()
	ctx := context.Background()
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	var same bool
	var total int64
	if err := tx.QueryRow(ctx, `WITH actual AS MATERIALIZED(SELECT * FROM public.read_legacy_overview($1,$2,$3)),
 expected AS(SELECT provider,action,date_trunc('hour',occurred_at,'UTC') occurred_at,count(*) events
 FROM public.events WHERE organization_id=$1 AND occurred_at>=greatest($2::timestamptz,public.conversation_retained_after()) AND occurred_at<=$3
 GROUP BY provider,action,date_trunc('hour',occurred_at,'UTC'))
 SELECT NOT EXISTS((SELECT * FROM actual EXCEPT ALL SELECT * FROM expected) UNION ALL (SELECT * FROM expected EXCEPT ALL SELECT * FROM actual)),
 coalesce((SELECT sum(events) FROM actual),0)::bigint`, p.org, after, before).Scan(&same, &total); err != nil || !same {
		t.Fatal("legacy summaries differ from independent retained-source counts", same, err)
	}
	return total
}

func TestLegacyOverviewBackfillWarmReadAvoidsClosedHourSourceScan(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedLegacyOverview(t, p, p.device, at.Add(time.Minute), 8192)
	if got := assertLegacyOverviewExact(t, p, at, at.Add(time.Hour)); got != 8192 {
		t.Fatal("raw fallback lost its seed", got)
	}
	drainLegacyOverview(t, p, pool)
	if got := assertLegacyOverviewExact(t, p, at, at.Add(time.Hour)); got != 8192 {
		t.Fatal("warm read lost its seed", got)
	}
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	reads := func() int64 {
		t.Helper()
		var n int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_stat_xact_user_tables
   WHERE relid IN(SELECT relid FROM pg_partition_tree('public.events'))`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// This is a branch/I-O oracle, not an optimizer benchmark. Prevent an
	// index-only fallback from hiding a full source scan from heap counters.
	if _, err := tx.Exec(ctx, `SET LOCAL enable_indexonlyscan=off`); err != nil {
		t.Fatal(err)
	}
	beforeControl := reads()
	var control int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE organization_id=$1 AND occurred_at>=$2 AND occurred_at<=$3`, p.org, at, at.Add(time.Hour)).Scan(&control); err != nil || control != 8192 {
		t.Fatal("raw source control changed", control, err)
	}
	if reads()-beforeControl < 8192 {
		t.Fatal("source tuple oracle did not detect its raw negative control")
	}
	initial := reads()
	var total int64
	if err := tx.QueryRow(ctx, `SELECT coalesce(sum(events),0)::bigint FROM public.read_legacy_overview($1,$2,$3)`, p.org, at, at.Add(time.Hour)).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if delta := reads() - initial; total != 8192 || delta > 4 {
		t.Fatal("warm closed-hour read scanned retained facts", total, delta)
	}
	rollbackReadmodelWork(tx)
	var summaries int64
	if err := p.admin.QueryRow(ctx, `SELECT sum(events)::bigint FROM public.readmodel_legacy_overview_rows
 WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3`, p.org, p.device, at).Scan(&summaries); err != nil || summaries != 8192 {
		t.Fatal("worker did not persist its grouped counts", summaries, err)
	}
	response := p.as("owner", "GET", "/api/overview", nil)
	requireHTTP(t, response, 200)
	var body struct {
		Providers []struct {
			Name    string `json:"name"`
			Events  int    `json:"events"`
			Blocked int    `json:"blocked"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range body.Providers {
		if v.Name == "synthetic-overview.example.invalid" {
			found = true
			if v.Events != 8192 || v.Blocked != 4096 {
				t.Fatal("HTTP overview lost weighted events", v)
			}
		}
	}
	if !found {
		t.Fatal("HTTP overview omitted the published provider")
	}
}

func TestLegacyOverviewDirtyOverlayAndLatePublicationRollbackRemainExact(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour)
	seedLegacyOverview(t, p, p.device, at.Add(time.Minute), 12)
	drainLegacyOverview(t, p, pool)
	seedLegacyOverview(t, p, p.device, at.Add(2*time.Minute), 3)
	if got := assertLegacyOverviewExact(t, p, at, at.Add(time.Hour)); got != 15 {
		t.Fatal("dirty overlay lost committed ingestion", got)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_work SET queued_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND family='legacy'`, p.org); err != nil {
		t.Fatal(err)
	}
	pass, err := processReadmodelBatchSelected(ctx, pool, p.org, 64, 0, false, "legacy", func(ctx context.Context, tx pgx.Tx, b []readmodelBucket) error {
		if err := publishLegacyOverviewBuckets(ctx, tx, b); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `SELECT 1/0`)
		return err
	})
	if err == nil || pass.Deferred != 1 || pass.Published != 0 {
		t.Fatal("failed late publication acknowledged its marker", pass, err)
	}
	var cached int64
	if err := p.admin.QueryRow(ctx, `SELECT sum(events)::bigint FROM public.readmodel_legacy_overview_rows WHERE organization_id=$1 AND bucket_start=$2`, p.org, at).Scan(&cached); err != nil || cached != 12 {
		t.Fatal("late SQL failure leaked partial summary changes", cached, err)
	}
	if got := assertLegacyOverviewExact(t, p, at, at.Add(time.Hour)); got != 15 {
		t.Fatal("deferred overlay lost committed source", got)
	}
	drainLegacyOverview(t, p, pool)
	if _, err := p.admin.Exec(ctx, `UPDATE public.events SET occurred_at=$3 WHERE organization_id=$1 AND device_id=$2 AND occurred_at=$4`, p.org, p.device, at.Add(time.Hour+time.Minute), at.Add(time.Minute+time.Microsecond)); err == nil {
		t.Fatal("source update moved an immutable ingestion timestamp")
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.events SET provider='synthetic-moved.example.invalid',action='blocked'
 WHERE organization_id=$1 AND device_id=$2 AND occurred_at=$3`, p.org, p.device, at.Add(time.Minute+time.Microsecond)); err != nil {
		t.Fatal(err)
	}
	assertLegacyOverviewExact(t, p, at, at.Add(2*time.Hour))
	drainLegacyOverview(t, p, pool)
	assertLegacyOverviewExact(t, p, at, at.Add(2*time.Hour))
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.events WHERE organization_id=$1 AND device_id=$2 AND provider='synthetic-moved.example.invalid'`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	assertLegacyOverviewExact(t, p, at, at.Add(2*time.Hour))
	drainLegacyOverview(t, p, pool)
	if got := assertLegacyOverviewExact(t, p, at, at.Add(2*time.Hour)); got != 14 {
		t.Fatal("source deletion survived in cached counts", got)
	}
}

func TestLegacyOverviewZeroDeviceEmptyCoverageAndPartialWindow(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	const zero = "00000000-0000-0000-0000-000000000000"
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,$3,'','test','0.0.0','approved')`, p.org, zero, hash(randomToken())); err != nil {
		t.Fatal(err)
	}
	// Certify empty days first. A later source commit must still dirty its hour.
	drainLegacyOverview(t, p, pool)
	at := time.Now().UTC().Truncate(time.Hour).Add(-4 * time.Hour)
	seedLegacyOverview(t, p, zero, at.Add(time.Minute), 7)
	if got := assertLegacyOverviewExact(t, p, at, at.Add(time.Hour)); got != 7 {
		t.Fatal("late source escaped completed coverage", got)
	}
	drainLegacyOverview(t, p, pool)
	if got := assertLegacyOverviewExact(t, p, at.Add(time.Minute+3*time.Microsecond), at.Add(time.Minute+6*time.Microsecond)); got != 4 {
		t.Fatal("partial-hour edges duplicated or omitted inclusive bounds", got)
	}
	if got := assertLegacyOverviewExact(t, p, at.Add(time.Minute+3*time.Microsecond), at.Add(time.Minute+3*time.Microsecond)); got != 1 {
		t.Fatal("point window duplicated its boundary", got)
	}
	future := time.Now().UTC().Add(2 * time.Hour)
	seedLegacyOverview(t, p, zero, future, 3)
	drainLegacyOverview(t, p, pool)
	assertLegacyOverviewExact(t, p, at, time.Now().UTC())
	if err := initializeProductionReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("legacy coverage could not survive migration retry", err)
	}
	if got := assertLegacyOverviewExact(t, p, at, at.Add(time.Hour)); got != 7 {
		t.Fatal("restart lost the zero UUID device", got)
	}
	// Construct a previously published hour whose maintenance deadline has passed.
	expired := time.Now().UTC().Truncate(time.Hour).Add(-40 * time.Hour)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_legacy_overview_buckets(organization_id,device_id,bucket_start,built_at,source_events)
  VALUES($1,$2,$3,statement_timestamp(),9)`, p.org, zero, expired); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_legacy_overview_rows(organization_id,device_id,bucket_start,provider,action,events)
  VALUES($1,$2,$3,'synthetic-expired-overview.example.invalid','observed',9)`, p.org, zero, expired); err != nil {
		t.Fatal(err)
	}
	if _, err := maintainLegacyOverview(ctx, pool, p.org); err != nil {
		t.Fatal(err)
	}
	var leftovers int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_legacy_overview_buckets WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3)
  +(SELECT count(*) FROM public.readmodel_legacy_overview_rows WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3)`, p.org, zero, expired).Scan(&leftovers); err != nil || leftovers != 0 {
		t.Fatal("expired header or derived cells survived bounded maintenance", leftovers, err)
	}
	if got := assertLegacyOverviewExact(t, p, at, at.Add(time.Hour)); got != 7 {
		t.Fatal("maintenance erased a live hour", got)
	}
	_, dependencyErr := p.admin.Exec(ctx, `DELETE FROM public.devices WHERE organization_id=$1 AND id=$2`, p.org, zero)
	var dependency *pgconn.PgError
	if !errors.As(dependencyErr, &dependency) || dependency.Code != "23503" {
		t.Fatal("device deletion did not enforce its retained source dependency", dependencyErr)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.events WHERE organization_id=$1 AND device_id=$2`, p.org, zero); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.devices WHERE organization_id=$1 AND id=$2`, p.org, zero); err != nil {
		t.Fatal(err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_legacy_overview_buckets WHERE organization_id=$1 AND device_id=$2)
  +(SELECT count(*) FROM public.readmodel_legacy_overview_rows WHERE organization_id=$1 AND device_id=$2)`, p.org, zero).Scan(&leftovers); err != nil || leftovers != 0 {
		t.Fatal("device erasure left derived legacy state", leftovers, err)
	}
}

func TestLegacyOverviewPrivateFunctionsEnforceScopeBoundsAndProducer(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	for _, query := range []string{
		`SELECT * FROM public.events`, `SELECT * FROM public.readmodel_legacy_overview_rows`, `SELECT * FROM public.readmodel_legacy_overview_coverage`,
		`SELECT * FROM milvago_storage.readmodel_legacy_overview_rows_h00`,
		`SELECT * FROM public.read_legacy_overview('00000000-0000-0000-0000-000000000000',now()-interval '1 hour',now())`,
	} {
		if _, err := pool.Exec(ctx, query); err == nil {
			t.Fatal("projector obtained forbidden raw/reader access", query)
		}
	}
	if _, err := p.a.db.Exec(ctx, `SELECT public.publish_legacy_overview_hours($1,ARRAY[$2::uuid],ARRAY[date_trunc('hour',now())])`, p.org, p.device); err == nil {
		t.Fatal("runtime invoked private publisher")
	}
	if _, err := pool.Exec(ctx, `SELECT public.next_legacy_overview_day($1)`, p.org); err == nil {
		t.Fatal("unscoped projector obtained a private scheduling result")
	}
	for _, query := range []string{
		`SELECT public.publish_legacy_overview_hours($1,ARRAY[]::uuid[],ARRAY[]::timestamptz[])`,
		`SELECT public.publish_legacy_overview_hours($1,ARRAY[$2::uuid,$2::uuid],ARRAY[date_trunc('hour',now()),date_trunc('hour',now())])`,
		`SELECT public.publish_legacy_overview_hours($1,ARRAY[$2::uuid],ARRAY['infinity'::timestamptz])`,
		`SELECT public.publish_legacy_overview_hours($1,ARRAY[$2::uuid],ARRAY[date_trunc('hour',now())+interval '1 minute'])`,
		`SELECT public.publish_legacy_overview_hours($1,ARRAY[$2::uuid],ARRAY[date_trunc('hour',now())])`,
	} {
		tx, err := beginReadmodelWork(ctx, pool, p.org)
		if err != nil {
			t.Fatal(err)
		}
		// The first case has one parameter; the other cases require the device.
		args := []any{p.org, p.device}
		if query == `SELECT public.publish_legacy_overview_hours($1,ARRAY[]::uuid[],ARRAY[]::timestamptz[])` {
			args = args[:1]
		}
		_, err = tx.Exec(ctx, query, args...)
		rollbackReadmodelWork(tx)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || (failure.Code != "22023" && failure.Code != "55000") {
			t.Fatal("private publication accepted bad scope or failed outside its checked boundary", query, err)
		}
	}
	for _, query := range []string{
		`SELECT * FROM public.read_legacy_overview($1,now()-interval '26 hours',now())`,
		`SELECT * FROM public.read_legacy_overview($1,now()-interval '1 hour',now()+interval '1 hour')`,
		`SELECT * FROM public.read_legacy_overview($1,'-infinity',now())`,
		`SELECT * FROM public.read_legacy_overview('00000000-0000-0000-0000-000000000000',now()-interval '1 hour',now())`,
	} {
		tx := identityBindingRuntimeTx(t, p)
		args := []any{p.org}
		if query == `SELECT * FROM public.read_legacy_overview('00000000-0000-0000-0000-000000000000',now()-interval '1 hour',now())` {
			args = nil
		}
		_, err := tx.Exec(ctx, query, args...)
		rollbackReadmodelWork(tx)
		if err == nil {
			t.Fatal("reader accepted an invalid window or another tenant", query)
		}
	}
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER queue_readmodel_change ON public.events`); err != nil {
		t.Fatal(err)
	}
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `SELECT * FROM public.read_legacy_overview($1,now()-interval '1 hour',now())`, p.org); err == nil {
		t.Fatal("reader served potentially stale counts without its producer")
	}
	if _, err := legacyOverviewInstalled(ctx, p.admin); err == nil {
		t.Fatal("catalog admission accepted the missing producer")
	}
}

func TestLegacyOverviewOnePassCountsNavigationAndCorrelatedAttachments(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,correlation_id)
 SELECT $1,$2,gen_random_uuid(),$3::timestamptz+n*interval '1 minute',kind,'synthetic-mixed-overview.example.invalid','chrome',source,action,1,characters,'unknown',correlation
 FROM (VALUES (1,'prompt','browser','blocked',12,'pair'),(2,'prompt','browser','observed',0,'pair'),
 (3,'navigation','browser','observed',0,''),(4,'prompt','browser','observed',0,'standalone'),
 (5,'prompt','native','blocked',12,'')) v(n,kind,source,action,characters,correlation)`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	seedLegacyOverview(t, p, p.device, at.Add(30*time.Minute), 3)
	drainLegacyOverview(t, p, pool)
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `SET LOCAL TimeZone='Asia/Kathmandu'`); err != nil {
		t.Fatal(err)
	}
	var raw, weighted string
	if err := tx.QueryRow(ctx, overviewQuery(false)).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, overviewQuery(true), p.org).Scan(&weighted); err != nil || raw != weighted {
		t.Fatal("weighted overview changed raw overview semantics", err)
	}
	var result struct {
		Events, Blocked, Navigations int
		Providers                    []struct {
			Name            string
			Events, Blocked int
		}
		Timeline []struct {
			Hour            time.Time
			Events, Blocked int
		}
	}
	if err := json.Unmarshal([]byte(weighted), &result); err != nil {
		t.Fatal(err)
	}
	// Two fixture prompts, three legacy prompts and two standalone/text browser
	// prompts contribute requests. Navigation has its own counter.
	if result.Events != 7 || result.Blocked != 2 || result.Navigations != 1 {
		t.Fatal("single-pass aggregates counted an attachment, native event or navigation as a request", weighted)
	}
	var hourly, closedHour int
	for _, v := range result.Timeline {
		hourly += v.Events
		if v.Hour.Equal(at) {
			closedHour = v.Events
		}
	}
	if len(result.Timeline) != 24 || hourly != 7 || closedHour != 5 {
		t.Fatal("single-pass overview changed its dense timeline", weighted)
	}
	matched := false
	for _, v := range result.Providers {
		if v.Name == "synthetic-mixed-overview.example.invalid" {
			matched = true
			if v.Events != 2 || v.Blocked != 1 {
				t.Fatal("provider group includes excluded attachment/native events", v)
			}
		}
	}
	if !matched {
		t.Fatal("provider group missing")
	}
	var zone string
	if err := tx.QueryRow(ctx, `SELECT current_setting('TimeZone')`).Scan(&zone); err != nil || zone != "Asia/Kathmandu" {
		t.Fatal("overview changed its caller's timezone", zone, err)
	}
	rollbackReadmodelWork(tx)
	for _, table := range []string{"events", "shadow_events"} {
		if _, err := p.admin.Exec(ctx, `DELETE FROM public.`+table+` WHERE organization_id=$1`, p.org); err != nil {
			t.Fatal(err)
		}
	}
	drainLegacyOverview(t, p, pool)
	tx = identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	if err := tx.QueryRow(ctx, overviewQuery(true), p.org).Scan(&weighted); err != nil {
		t.Fatal(err)
	}
	result.Events, result.Blocked, result.Navigations = 99, 99, 99
	if err := json.Unmarshal([]byte(weighted), &result); err != nil || result.Events != 0 || result.Blocked != 0 || result.Navigations != 0 || len(result.Providers) != 0 || len(result.Timeline) != 24 {
		t.Fatal("empty overview omitted its zero aggregate or dense timeline", weighted, err)
	}
}

func TestLegacyOverviewMigrationRejectsBrokenDeletionDependency(t *testing.T) {
	p, _ := newLegacyOverviewFixture(t)
	ctx := context.Background()
	tx, err := temporalTx(ctx, p.admin)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var name string
	if err := tx.QueryRow(ctx, `SELECT conname FROM pg_constraint WHERE conrelid='public.readmodel_legacy_overview_buckets'::regclass
 AND contype='f' AND conparentid=0 AND confrelid='public.devices'::regclass`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE public.readmodel_legacy_overview_buckets DROP CONSTRAINT `+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err := initializeLegacyOverview(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("migration accepted derived state without device deletion cascade")
	}
}

func TestLegacyOverviewConcurrentIngestionAfterPublicationKeepsDirtyMarker(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedLegacyOverview(t, p, p.device, at.Add(time.Minute), 7)
	drainLegacyOverview(t, p, pool)
	seedLegacyOverview(t, p, p.device, at.Add(2*time.Minute), 1)
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_work SET queued_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND family='legacy'`, p.org); err != nil {
		t.Fatal(err)
	}
	writerPID := make(chan uint32, 1)
	writerDone := make(chan error, 1)
	started := false
	pass, err := processReadmodelBatchSelected(ctx, pool, p.org, 64, 0, false, "legacy", func(work context.Context, tx pgx.Tx, b []readmodelBucket) error {
		if err := publishLegacyOverviewBuckets(work, tx, b); err != nil {
			return err
		}
		started = true
		go func() {
			source, err := tenantTx(ctx, p.a.db, p.org)
			if err != nil {
				writerDone <- err
				return
			}
			defer rollbackReadmodelWork(source)
			writerPID <- source.Conn().PgConn().PID()
			if _, err = source.Exec(ctx, `INSERT INTO public.events(organization_id,device_id,id,occurred_at,provider,action,source,characters,labels)
    VALUES($1,$2,gen_random_uuid(),$3,'synthetic-overview.example.invalid','observed','browser',12,'[]'::jsonb)`, p.org, p.device, at.Add(3*time.Minute)); err == nil {
				err = source.Commit(ctx)
			}
			writerDone <- err
		}()
		var pid uint32
		select {
		case pid = <-writerPID:
		case err := <-writerDone:
			writerDone <- err
			return errors.New("concurrent writer did not acquire its fixture connection")
		case <-work.Done():
			return work.Err()
		}
		deadline := time.NewTimer(2 * time.Second)
		defer deadline.Stop()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			var blocked bool
			if err := p.admin.QueryRow(work, `SELECT $1::integer=ANY(pg_blocking_pids($2::integer))`, tx.Conn().PgConn().PID(), pid).Scan(&blocked); err != nil {
				return err
			}
			if blocked {
				return nil
			}
			select {
			case err := <-writerDone:
				writerDone <- err
				return errors.New("source committed before publication released its dirty-marker lock")
			case <-deadline.C:
				return errors.New("source did not reach the expected publication fence")
			case <-work.Done():
				return work.Err()
			case <-tick.C:
			}
		}
	})
	if started {
		select {
		case writerErr := <-writerDone:
			if writerErr != nil {
				t.Fatal("concurrent ingestion failed", writerErr)
			}
		case <-ctx.Done():
			t.Fatal("concurrent source did not finish after publication", ctx.Err())
		}
	}
	if err != nil || pass.Published != 1 {
		t.Fatal("publication could not coordinate with its source producer", pass, err)
	}
	var dirty int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND family='legacy' AND bucket_start=$2`, p.org, at).Scan(&dirty); err != nil || dirty != 1 {
		t.Fatal("publication acknowledged the concurrent writer's next marker", dirty, err)
	}
	if got := assertLegacyOverviewExact(t, p, at, at.Add(time.Hour)); got != 9 {
		t.Fatal("dirty overlay lost the writer racing publication", got)
	}
	drainLegacyOverview(t, p, pool)
	if got := assertLegacyOverviewExact(t, p, at, at.Add(time.Hour)); got != 9 {
		t.Fatal("retry lost the writer racing publication", got)
	}
}

func TestLegacyOverviewExpiredSummariesStillReadRetainedOldWindow(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	at := time.Now().UTC().Truncate(time.Hour).Add(-40 * time.Hour)
	seedLegacyOverview(t, p, p.device, at.Add(time.Minute), 3)
	drainLegacyOverview(t, p, pool)
	if got := assertLegacyOverviewExact(t, p, at, at.Add(time.Hour)); got != 3 {
		t.Fatal("expired summaries hid retained legacy source", got)
	}
}
