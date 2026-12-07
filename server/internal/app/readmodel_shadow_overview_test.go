package app

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func seedShadowOverview(t *testing.T, p *projectionFixture, device string, at time.Time, count int) {
	t.Helper()
	prepareFixtureFactDay(t, p.admin, at)
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity)
 SELECT $1,$2,gen_random_uuid(),$3::timestamptz+n*interval '1 microsecond','prompt',
 'synthetic-overview.example.invalid','browser','chrome',CASE WHEN n%2=0 THEN 'blocked' ELSE 'observed' END,1,12,'unknown'
 FROM generate_series(1,$4::integer) n`, p.org, device, at, count); err != nil {
		t.Fatal(err)
	}
}

func drainShadowOverview(t *testing.T, p *projectionFixture, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	for range 8 {
		if _, err := maintainShadowOverview(ctx, pool, p.org); err != nil {
			t.Fatal(err)
		}
	}
	for range 32 {
		if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_shadow_overview_work
   SET queued_at=clock_timestamp()-interval '1 second',available_at=clock_timestamp()-interval '1 second'
   WHERE organization_id=$1`, p.org); err != nil {
			t.Fatal(err)
		}
		pass, err := processShadowOverviewBatch(ctx, pool, p.org)
		if err != nil || pass.Deferred != 0 {
			t.Fatal("shadow overview publication failed", pass, err)
		}
		if pass.Claimed == 0 {
			return
		}
	}
	t.Fatal("shadow overview queue did not drain within its finite fixture bound")
}

func TestShadowOverviewSourceBoundsPreservePublishedRows(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	first := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	cases := []struct {
		name     string
		at       time.Time
		provider string
		count    int
	}{
		{"events", first, "synthetic-bound.example.invalid", 60000},
		{"bytes", first.Add(-time.Hour), strings.Repeat("é", 400), 10000},
	}
	for _, tc := range cases {
		seedShadowOverview(t, p, p.device, tc.at, 1)
	}
	drainShadowOverview(t, p, pool)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity)
 SELECT $1,$2,gen_random_uuid(),$3::timestamptz+n*interval '1 microsecond','prompt',
 $4,'browser','chrome','observed',1,12,'unknown' FROM generate_series(1,$5::integer) n`,
				p.org, p.device, tc.at.Add(time.Second), tc.provider, tc.count); err != nil {
				t.Fatal(err)
			}
			tx, err := beginReadmodelWork(ctx, pool, p.org)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			_, err = tx.Exec(ctx, `SELECT public.publish_shadow_overview_hours($1,ARRAY[$2::uuid],ARRAY[$3::timestamptz])`,
				p.org, p.device, tc.at)
			var sqlErr *pgconn.PgError
			if !errors.As(err, &sqlErr) || sqlErr.Code != "54000" || sqlErr.Message != "shadow overview source batch exceeds its bound" {
				t.Fatal("publication did not reject the oversized source", err)
			}
			rollbackReadmodelWork(tx)
			var unchanged bool
			if err := p.admin.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM public.readmodel_shadow_overview_buckets WHERE (organization_id,device_id,bucket_start)=($1,$2,$3) AND source_events=1)
 AND (SELECT count(*)=1 AND sum(events)=1 FROM public.readmodel_shadow_overview_rows WHERE (organization_id,device_id,bucket_start)=($1,$2,$3))
 AND EXISTS(SELECT 1 FROM public.readmodel_shadow_overview_work WHERE (organization_id,device_id,bucket_start)=($1,$2,$3))`,
				p.org, p.device, tc.at).Scan(&unchanged); err != nil || !unchanged {
				t.Fatal("source rejection changed a published row or lost its marker", unchanged, err)
			}
		})
	}
}

func assertShadowOverviewExact(t *testing.T, p *projectionFixture, after, before time.Time) int64 {
	t.Helper()
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	var same bool
	var total int64
	if err := tx.QueryRow(context.Background(), `WITH actual AS MATERIALIZED(SELECT * FROM public.read_shadow_overview($1,$2,$3)),
 expected AS(SELECT provider,action,kind,date_trunc('hour',occurred_at,'UTC') occurred_at,count(*) events
 FROM public.shadow_events WHERE organization_id=$1 AND source='browser' AND octet_length(provider)<=800
 AND (kind='navigation' OR (kind='prompt' AND (characters>0 OR correlation_id='')))
 AND occurred_at>=greatest($2::timestamptz,public.conversation_retained_after()) AND occurred_at<=$3
 GROUP BY provider,action,kind,date_trunc('hour',occurred_at,'UTC'))
 SELECT NOT EXISTS((SELECT * FROM actual EXCEPT ALL SELECT * FROM expected) UNION ALL (SELECT * FROM expected EXCEPT ALL SELECT * FROM actual)),
 coalesce((SELECT sum(events) FROM actual),0)::bigint`, p.org, after, before).Scan(&same, &total); err != nil || !same {
		t.Fatal("shadow summaries differ from independent eligible-source counts", same, err)
	}
	return total
}

func TestShadowOverviewCachedReadsAvoidClosedAndCurrentHourSourceScan(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	type counters struct {
		Events  int `json:"events"`
		Blocked int `json:"blocked"`
	}
	initialResponse := p.as("owner", "GET", "/api/overview", nil)
	requireHTTP(t, initialResponse, 200)
	var initialCounters counters
	if err := json.Unmarshal(initialResponse.Body.Bytes(), &initialCounters); err != nil {
		t.Fatal(err)
	}
	baseline := assertShadowOverviewExact(t, p, at, time.Now().UTC())
	seedShadowOverview(t, p, p.device, at.Add(time.Minute), 8192)
	seedShadowOverview(t, p, p.device, time.Now().UTC().Add(-time.Second), 2)
	if got := assertShadowOverviewExact(t, p, at, time.Now().UTC()); got != baseline+8194 {
		t.Fatal(got)
	}
	drainShadowOverview(t, p, pool)
	if got := assertShadowOverviewExact(t, p, at, time.Now().UTC()); got != baseline+8194 {
		t.Fatal(got)
	}
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	reads := func() int64 {
		t.Helper()
		var n int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_stat_xact_user_tables
   WHERE relid IN(SELECT relid FROM pg_partition_tree('public.shadow_events'))`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	scans := func() int64 {
		t.Helper()
		var n int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(seq_scan+coalesce(idx_scan,0)),0)::bigint FROM pg_stat_xact_user_tables
   WHERE relid IN(SELECT relid FROM pg_partition_tree('public.shadow_events'))`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	beforeControl := scans()
	var control int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND occurred_at>=$2 AND occurred_at<=$3`, p.org, at, time.Now().UTC()).Scan(&control); err != nil || control != baseline+8194 {
		t.Fatal("raw scan control lost source facts", control, err)
	}
	if scans() <= beforeControl {
		t.Fatal("source scan oracle did not detect its raw negative control")
	}
	initialScans := scans()
	initial := reads()
	var total int64
	if err := tx.QueryRow(ctx, `SELECT sum(events)::bigint FROM public.read_shadow_overview($1,$2,statement_timestamp())`, p.org, at).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if delta := reads() - initial; total != baseline+8194 || delta > 4 || scans() != initialScans {
		t.Fatal("warm shadow counters scanned their source", total, delta)
	}
	rollbackReadmodelWork(tx)
	response := p.as("owner", "GET", "/api/overview", nil)
	requireHTTP(t, response, 200)
	var body counters
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.Events != initialCounters.Events+8194 || body.Blocked != initialCounters.Blocked+4097 {
		t.Fatal("HTTP overview did not use exact weighted Shadow counts", body, err)
	}
}

func TestShadowOverviewDirtyRowsPartialWindowsAndAttachmentCountsStayExact(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedShadowOverview(t, p, p.device, at.Add(10*time.Minute), 4)
	seedShadowOverview(t, p, p.device, at.Add(40*time.Minute), 8)
	seedLegacyOverview(t, p, p.device, at.Add(time.Minute), 3)
	seedAttachmentIndexEvent(t, p, p.device, at.Add(20*time.Minute), "synthetic-overlay-pair", 12, "prompt")
	seedAttachmentIndexEvent(t, p, p.device, at.Add(21*time.Minute), "synthetic-overlay-pair", 0, "prompt")
	seedAttachmentIndexEvent(t, p, p.device, at.Add(22*time.Minute), "synthetic-overlay-unpaired", 0, "prompt")
	seedAttachmentIndexEvent(t, p, p.device, at.Add(23*time.Minute), "", 0, "prompt")
	seedAttachmentIndexEvent(t, p, p.device, at.Add(24*time.Minute), "", 0, "navigation")
	seedAttachmentIndexEvent(t, p, p.device, at.Add(25*time.Minute), "", 12, "response")
	seedShadowOverview(t, p, p.device, time.Now().UTC().Add(2*time.Hour), 1)
	drainLegacyOverview(t, p, pool)
	drainShadowOverview(t, p, pool)
	if got := assertShadowOverviewExact(t, p, at.Add(10*time.Minute), at.Add(30*time.Minute)); got != 7 {
		t.Fatal("partial cached hour changed inclusive bounds", got)
	}
	compare := func() {
		t.Helper()
		tx := identityBindingRuntimeTx(t, p)
		defer rollbackReadmodelWork(tx)
		if _, err := tx.Exec(ctx, `SET LOCAL TimeZone='Asia/Kathmandu'`); err != nil {
			t.Fatal(err)
		}
		var raw string
		if err := tx.QueryRow(ctx, overviewQuery(false)).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		for _, flags := range [][2]bool{{false, true}, {true, false}, {true, true}} {
			var actual string
			if err := tx.QueryRow(ctx, overviewQueryWithProjections(flags[0], flags[1]), p.org).Scan(&actual); err != nil || actual != raw {
				t.Fatal("projected dashboard differs from raw source", flags, actual, raw, err)
			}
		}
	}
	compare()
	for _, query := range []string{
		`UPDATE public.shadow_events SET kind='response' WHERE organization_id=$1 AND kind='navigation'`,
		`UPDATE public.shadow_events SET action='blocked' WHERE organization_id=$1 AND kind='prompt' AND characters>0`,
		`DELETE FROM public.shadow_events WHERE organization_id=$1 AND correlation_id='synthetic-overlay-pair' AND characters>0`,
	} {
		if _, err := p.admin.Exec(ctx, query, p.org); err != nil {
			t.Fatal(err)
		}
	}
	compare()
	assertShadowOverviewExact(t, p, at, at.Add(time.Hour))
	drainShadowOverview(t, p, pool)
	compare()
}

func TestShadowOverviewFailedPublicationPreservesIndependentWork(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedShadowOverview(t, p, p.device, at.Add(time.Minute), 7)
	pass, err := processReadmodelBatchQueue(ctx, pool, p.org, 64, 0, false, "shadow", shadowOverviewReadmodelQueue, func(work context.Context, tx pgx.Tx, b []readmodelBucket) error {
		if err := publishShadowOverviewBuckets(work, tx, b); err != nil {
			return err
		}
		_, err := tx.Exec(work, `SELECT 1/0`)
		return err
	})
	if err == nil || pass.Deferred != 1 || pass.Published != 0 {
		t.Fatal("failed publication did not defer", pass, err)
	}
	var markers, rows int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_shadow_overview_work WHERE organization_id=$1 AND attempts=1),
  (SELECT count(*) FROM public.readmodel_shadow_overview_buckets WHERE organization_id=$1)`, p.org).Scan(&markers, &rows); err != nil || markers != 1 || rows != 0 {
		t.Fatal("savepoint leaked partial publication or lost work", markers, rows, err)
	}
	if _, err := processRuntimeReadmodelBatch(ctx, pool, p.org); err != nil {
		t.Fatal(err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_shadow_overview_work WHERE organization_id=$1`, p.org).Scan(&markers); err != nil || markers != 1 {
		t.Fatal("main worker acknowledged independent overview work", markers, err)
	}
	drainShadowOverview(t, p, pool)
	if got := assertShadowOverviewExact(t, p, at, at.Add(time.Hour)); got != 7 {
		t.Fatal(got)
	}
}

func TestShadowOverviewPrivateAuthorityExpiryAndOldWindowFallback(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	old := time.Now().UTC().Truncate(time.Hour).Add(-40 * time.Hour)
	seedShadowOverview(t, p, p.device, old.Add(time.Minute), 3)
	if _, err := p.admin.Exec(ctx, `WITH header AS (
  INSERT INTO public.readmodel_shadow_overview_buckets(organization_id,device_id,bucket_start,built_at,source_events,first_event,last_event)
  VALUES($1,$2,$3,statement_timestamp(),1,$3::timestamptz+interval '1 minute',$3::timestamptz+interval '1 minute') RETURNING *)
  INSERT INTO public.readmodel_shadow_overview_rows(organization_id,device_id,bucket_start,provider,action,kind,events,first_event,last_event)
  SELECT organization_id,device_id,bucket_start,'synthetic-overview.example.invalid','observed','prompt',1,first_event,last_event FROM header`, p.org, p.device, old); err != nil {
		t.Fatal(err)
	}
	drainShadowOverview(t, p, pool)
	var leftovers int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_shadow_overview_buckets WHERE organization_id=$1 AND bucket_start=$2)
  +(SELECT count(*) FROM public.readmodel_shadow_overview_rows WHERE organization_id=$1 AND bucket_start=$2)`, p.org, old).Scan(&leftovers); err != nil || leftovers != 0 {
		t.Fatal("expired private counts did not cascade", leftovers, err)
	}
	if got := assertShadowOverviewExact(t, p, old, old.Add(time.Hour)); got != 3 {
		t.Fatal("expired summaries hid retained old source", got)
	}
	for _, role := range []*pgxpool.Pool{p.a.db, pool} {
		tx, err := tenantTx(ctx, role, p.org)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SELECT * FROM public.readmodel_shadow_overview_rows`); err == nil {
			t.Fatal("private counts became directly readable")
		}
		rollbackReadmodelWork(tx)
	}
	tx := identityBindingRuntimeTx(t, p)
	if _, err := tx.Exec(ctx, `SELECT * FROM public.read_shadow_overview('d4320000-0000-4000-8000-000000000001',now()-interval '1 hour',statement_timestamp())`); err == nil {
		t.Fatal("foreign tenant scope accepted")
	}
	rollbackReadmodelWork(tx)
	tx = identityBindingRuntimeTx(t, p)
	if _, err := tx.Exec(ctx, `SELECT public.publish_shadow_overview_hours($1,ARRAY[$2::uuid],ARRAY[date_trunc('hour',now(),'UTC')])`, p.org, p.device); err == nil {
		t.Fatal("API principal obtained publication authority")
	}
	rollbackReadmodelWork(tx)
	for _, query := range []string{
		`SELECT * FROM public.read_shadow_overview($1,now()-interval '26 hours',now())`,
		`SELECT * FROM public.read_shadow_overview($1,now(),now()+interval '1 hour')`,
		`SELECT * FROM public.read_shadow_overview($1,'-infinity',now())`,
	} {
		read := identityBindingRuntimeTx(t, p)
		if _, err := read.Exec(ctx, query, p.org); err == nil {
			t.Fatal("invalid private read window accepted", query)
		}
		rollbackReadmodelWork(read)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.shadow_events DISABLE TRIGGER queue_shadow_overview_change`); err != nil {
		t.Fatal(err)
	}
	if _, err := shadowOverviewInstalled(ctx, p.admin); err == nil {
		t.Fatal("disabled producer was treated as a usable cache")
	}
}

func TestShadowOverviewGoIngestionPublishesAndReplayDoesNotDoubleCount(t *testing.T) {
	p, pool, x, event := newShadowOverviewIngestFixture(t)
	assertBindingIngestAck(t, x, event)
	assertBindingIngestAck(t, x, event)
	drainShadowOverview(t, p, pool)
	assertShadowOverviewExact(t, p, event.OccurredAt.Add(-time.Second), time.Now().UTC())
	read := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(read)
	var prompts int64
	if err := read.QueryRow(context.Background(), `SELECT coalesce(sum(events),0)::bigint FROM public.read_shadow_overview($1,$2,statement_timestamp())
 WHERE kind='prompt' AND provider='chatgpt.com'`, p.org, event.OccurredAt.Add(-time.Second)).Scan(&prompts); err != nil || prompts != 1 {
		t.Fatal("Go ingestion or replay changed the published prompt count", prompts, err)
	}
}

func TestReadmodelQueueRejectsUnknownOrCrossedConsumer(t *testing.T) {
	for _, queue := range []readmodelQueue{3, 255} {
		if _, err := queue.relation(); err == nil {
			t.Fatal("unknown queue accepted", queue)
		}
		if _, err := processReadmodelBatchQueue(context.Background(), nil, "invalid", 1, 0, false, "shadow", queue, func(context.Context, pgx.Tx, []readmodelBucket) error { return nil }); err == nil {
			t.Fatal("unknown queue reached publication")
		}
	}
	if _, err := claimReadmodelBatchQueue(context.Background(), nil, "invalid", 1, 0, true, "shadow", shadowOverviewReadmodelQueue); err == nil {
		t.Fatal("conversation claim reached shadow overview queue")
	}
	if _, err := claimReadmodelBatchQueue(context.Background(), nil, "invalid", 1, 0, false, "legacy", shadowOverviewReadmodelQueue); err == nil {
		t.Fatal("legacy claim reached shadow overview queue")
	}
	if _, err := claimReadmodelBatchFamily(context.Background(), nil, "invalid", 1, 0, false, "shadow"); err == nil {
		t.Fatal("main queue admitted a consumer reserved to the independent queue")
	}
}

func TestShadowOverviewZeroDeviceCurrentFloorAndDeletionCascade(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	zero := "00000000-0000-0000-0000-000000000000"
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,$3,'','test','0.0.0','approved')`, p.org, zero, hash(randomToken())); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedShadowOverview(t, p, zero, at.Add(time.Minute), 1)
	seedShadowOverview(t, p, zero, at.Add(40*time.Minute), 1)
	drainShadowOverview(t, p, pool)
	if got := assertShadowOverviewExact(t, p, at, at.Add(time.Hour)); got != 2 {
		t.Fatal("real zero UUID disappeared from publication", got)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.conversation_read_floors(organization_id,retained_after) VALUES($1,$2)
 ON CONFLICT(organization_id) DO UPDATE SET retained_after=greatest(conversation_read_floors.retained_after,excluded.retained_after)`, p.org, at.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := assertShadowOverviewExact(t, p, at, at.Add(time.Hour)); got != 1 {
		t.Fatal("cached counts bypassed the committed current floor", got)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2`, p.org, zero); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.devices WHERE organization_id=$1 AND id=$2`, p.org, zero); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_shadow_overview_work WHERE organization_id=$1 AND device_id=$2)
 +(SELECT count(*) FROM public.readmodel_shadow_overview_buckets WHERE organization_id=$1 AND device_id=$2)
 +(SELECT count(*) FROM public.readmodel_shadow_overview_rows WHERE organization_id=$1 AND device_id=$2)`, p.org, zero).Scan(&left); err != nil || left != 0 {
		t.Fatal("removed device kept private counts or work", left, err)
	}
}

func TestShadowOverviewLoadObserverIncludesIndependentQueue(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if err := initializeRuntimeReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if _, err := readProductionProjectorQueueAge(ctx, p.observabilityFixture); err != nil {
		t.Fatal("observer failed without optional overview queue", err)
	}
	if _, err := readProductionProjectorQueueCount(ctx, p.observabilityFixture); err != nil {
		t.Fatal("observer count failed without optional overview queue", err)
	}
	if err := initializeProductionReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedShadowOverview(t, p, p.device, at.Add(time.Minute), 1)
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_work SET queued_at=clock_timestamp() WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_shadow_overview_work SET queued_at=clock_timestamp()-interval '1 minute' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	age, err := readProductionProjectorQueueAge(ctx, p.observabilityFixture)
	if err != nil || age < 59000 || age > 70000 {
		t.Fatal("load observer missed the independent queue age", age, err)
	}
	count, err := readProductionProjectorQueueCount(ctx, p.observabilityFixture)
	if err != nil {
		t.Fatal(err)
	}
	var expected int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1)
 +(SELECT count(*) FROM public.readmodel_shadow_overview_work WHERE organization_id=$1)`, p.org).Scan(&expected); err != nil || count != expected || count < 2 {
		t.Fatal("load observer missed independent pending work", count, expected, err)
	}
}

func TestShadowOverviewConcurrentIngestionAfterPublicationKeepsDirtyMarker(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// The observer keeps the fixture's single migration connection. A second
	// fixture-only pool lets the producer wait without starving that observer.
	writerConfig := p.admin.Config().Copy()
	writerConfig.MaxConns, writerConfig.MinConns = 1, 0
	writerPool, err := pgxpool.NewWithConfig(ctx, writerConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writerPool.Close)
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedShadowOverview(t, p, p.device, at.Add(time.Minute), 7)
	drainShadowOverview(t, p, pool)
	seedShadowOverview(t, p, p.device, at.Add(2*time.Minute), 1)
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_shadow_overview_work SET queued_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND family='shadow'`, p.org); err != nil {
		t.Fatal(err)
	}
	writerPID := make(chan uint32, 1)
	writerDone := make(chan error, 1)
	started := false
	pass, err := processReadmodelBatchQueue(ctx, pool, p.org, 64, 0, false, "shadow", shadowOverviewReadmodelQueue, func(work context.Context, tx pgx.Tx, b []readmodelBucket) error {
		if err := publishShadowOverviewBuckets(work, tx, b); err != nil {
			return err
		}
		started = true
		go func() {
			source, err := tenantTx(ctx, writerPool, p.org)
			if err != nil {
				writerDone <- err
				return
			}
			defer rollbackReadmodelWork(source)
			writerPID <- source.Conn().PgConn().PID()
			if _, err = source.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,provider,action,source,tool,kind,policy_revision,characters,sensitivity)
    VALUES($1,$2,gen_random_uuid(),$3,'synthetic-overview.example.invalid','observed','browser','chrome','prompt',1,12,'unknown')`, p.org, p.device, at.Add(3*time.Minute)); err == nil {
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
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_shadow_overview_work WHERE organization_id=$1 AND family='shadow' AND bucket_start=$2`, p.org, at).Scan(&dirty); err != nil || dirty != 1 {
		t.Fatal("publication acknowledged the concurrent writer's next marker", dirty, err)
	}
	if got := assertShadowOverviewExact(t, p, at, at.Add(time.Hour)); got != 9 {
		t.Fatal("dirty overlay lost the writer racing publication", got)
	}
	drainShadowOverview(t, p, pool)
	if got := assertShadowOverviewExact(t, p, at, at.Add(time.Hour)); got != 9 {
		t.Fatal("retry lost the writer racing publication", got)
	}
}

func TestShadowOverviewWideProviderMetadataUsesExactLiveFallback(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	for _, provider := range []string{strings.Repeat("x", 101), strings.Repeat("x", 200), strings.Repeat("é", 400), strings.Repeat("é", 401)} {
		id := seedAttachmentIndexEvent(t, p, p.device, at.Add(time.Minute), "", 12, "prompt")
		if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET provider=$3 WHERE organization_id=$1 AND id=$2::uuid`, p.org, id, provider); err != nil {
			t.Fatal(err)
		}
	}
	drainLegacyOverview(t, p, pool)
	drainShadowOverview(t, p, pool)
	if got := assertShadowOverviewExact(t, p, at, at.Add(time.Hour)); got != 3 {
		t.Fatal("bounded provider summary changed", got)
	}
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	var raw, actual string
	if err := tx.QueryRow(ctx, overviewQuery(false)).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, overviewQueryWithProjections(true, true), p.org).Scan(&actual); err != nil || raw != actual {
		t.Fatal("wide-provider live fallback lost exact dashboard counts", raw, actual, err)
	}
}

func newShadowOverviewIngestFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool, ingestBatchFixture, V2Event) {
	t.Helper()
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	credential := randomToken()
	if _, err := p.admin.Exec(ctx, `UPDATE public.devices SET credential_hash=$3 WHERE organization_id=$1 AND id=$2`, p.org, p.device, hash(credential)); err != nil {
		t.Fatal(err)
	}
	config := defaultShadowConfig()
	config.Collection.StoreContent = true
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `INSERT INTO public.shadow_settings(organization_id,configuration) VALUES($1,$2)
 ON CONFLICT(organization_id) DO UPDATE SET configuration=excluded.configuration,revision=nextval('shadow_revision')`, p.org, raw); err != nil {
		t.Fatal(err)
	}
	work := identityBindingRuntimeTx(t, p)
	effective, err := p.a.effectiveShadow(ctx, work, p.org, p.device)
	rollbackReadmodelWork(work)
	if err != nil {
		t.Fatal(err)
	}
	var revision int64
	if err = p.admin.QueryRow(ctx, `SELECT max(revision) FROM public.detection_catalogs`).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	prompt := "Synthetic delayed binding content"
	event := V2Event{ID: "a8310000-0000-4000-8000-000000000001", OccurredAt: time.Now().UTC(), Kind: "prompt", Provider: "chatgpt.com", Source: "browser", Tool: "chrome", Action: "observed", Characters: 32, Labels: []string{}, PolicyRevision: effective.Revision, CatalogRevision: &revision, Detector: "network", User: "synthetic-binding-account", Prompt: &prompt}
	x := ingestBatchFixture{f: p.observabilityFixture, credential: credential, device: p.device, counts: &ingestQueryCounts{}}
	return p, pool, x, event
}
