package app

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func drainContentEnvelope(t *testing.T, p *projectionFixture, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	for range 8 {
		if _, err := maintainContentEnvelope(ctx, pool, p.org); err != nil {
			t.Fatal(err)
		}
	}
	for range 32 {
		if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_work SET queued_at=clock_timestamp()-interval '1 second',available_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND family='content'`, p.org); err != nil {
			t.Fatal(err)
		}
		pass, err := processContentEnvelopeBatch(ctx, pool, p.org)
		if err != nil || pass.Deferred != 0 {
			t.Fatal(pass, err)
		}
		if pass.Claimed == 0 {
			return
		}
	}
	t.Fatal("content queue did not drain within fixture bound")
}

func TestContentEnvelopeCensusSkipsExpiredDay(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	tx, err := beginReadmodelWork(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)

	var expired, completed bool
	var roots int
	var queued int64
	err = tx.QueryRow(ctx, `WITH oldest AS (
 SELECT date_trunc('day',statement_timestamp(),'UTC')-interval '48 hours' AS day_at
)
SELECT oldest.day_at+interval '24 hours'<=date_trunc('hour',statement_timestamp(),'UTC')-interval '26 hours',
       result.roots,result.queued,result.completed
FROM oldest CROSS JOIN LATERAL public.enqueue_content_day($1,oldest.day_at,16) result`, p.org).
		Scan(&expired, &roots, &queued, &completed)
	if err != nil || !completed {
		t.Fatalf("oldest eligible census did not complete: %v, %v", completed, err)
	}
	if expired {
		if roots != 0 || queued != 0 {
			t.Fatalf("expired day visited %d devices and queued %d buckets", roots, queued)
		}
	} else if roots != 1 || queued == 0 {
		t.Fatalf("day with live buckets visited %d devices and queued %d buckets", roots, queued)
	}
}

func contentFixtureTime(t *testing.T, p *projectionFixture) time.Time {
	t.Helper()
	var at time.Time
	if err := p.admin.QueryRow(context.Background(), `SELECT occurred_at FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3`, p.org, p.device, p.event).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

func seedEnvelopeContent(t *testing.T, p *projectionFixture, at, expiry time.Time) {
	t.Helper()
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.shadow_content(organization_id,device_id,event_id,event_occurred_at,encrypted,expires_at)
 VALUES($1,$2,$3,$4,decode('ab','hex'),$5)`, p.org, p.device, p.event, at, expiry); err != nil {
		t.Fatal(err)
	}
}

func assertContentEnvelopeSourceExact(t *testing.T, p *projectionFixture, at time.Time, want bool) {
	t.Helper()
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var actual, expected bool
	if err := tx.QueryRow(ctx, `SELECT public.retained_content_available($1,$2,$3,$4),EXISTS(SELECT 1 FROM public.shadow_content c WHERE c.organization_id=$1 AND c.device_id=$2 AND c.event_id=$3 AND c.event_occurred_at=$4 AND c.expires_at>now())`, p.org, p.device, p.event, at).Scan(&actual, &expected); err != nil || actual != expected || actual != want {
		t.Fatal(actual, expected, want, err)
	}
}

func TestContentEnvelopeWarmNegativeReadAvoidsSourcePartitions(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	at := contentFixtureTime(t, p)
	drainContentEnvelope(t, p, pool)
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if _, err := tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
			t.Fatal(err)
		}
		var available bool
		if err := tx.QueryRow(ctx, `SELECT public.retained_content_available($1,$2,$3,$4)`, p.org, p.device, p.event, at).Scan(&available); err != nil || available {
			t.Fatal(mode, available, err)
		}
		var locks int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE l.pid=pg_backend_pid() AND c.relkind IN('r','p') AND n.nspname IN('public','milvago_storage')
 AND(c.relname='shadow_content' OR c.relname LIKE 'shadow_content_d%' OR c.relname='shadow_content_overflow')`).Scan(&locks); err != nil || locks != 0 {
			t.Fatal("negative cache touched source partitions", mode, locks, err)
		}
		rollbackReadmodelWork(tx)
	}
	// The same reader must actually resolve the source once coverage is absent.
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.readmodel_content_hours WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var available bool
	if err := tx.QueryRow(ctx, `SELECT public.retained_content_available($1,$2,$3,$4)`, p.org, p.device, p.event, at).Scan(&available); err != nil || available {
		t.Fatal(available, err)
	}
	var leaves int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation WHERE l.pid=pg_backend_pid() AND c.relkind='r' AND c.relname LIKE 'shadow_content_d%'`).Scan(&leaves); err != nil || leaves != 1 {
		t.Fatal("missing coverage did not use its exact source day", leaves, err)
	}
}

func TestContentEnvelopeDirtyInsertExpiryAndDeleteRemainExact(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	at := contentFixtureTime(t, p)
	ctx := context.Background()
	drainContentEnvelope(t, p, pool)
	assertContentEnvelopeSourceExact(t, p, at, false)
	seedEnvelopeContent(t, p, at, time.Now().UTC().Add(time.Hour))
	assertContentEnvelopeSourceExact(t, p, at, true)
	drainContentEnvelope(t, p, pool)
	assertContentEnvelopeSourceExact(t, p, at, true)
	var hasRows bool
	if err := p.admin.QueryRow(ctx, `SELECT has_rows FROM public.readmodel_content_hours WHERE organization_id=$1 AND device_id=$2 AND bucket_start=date_trunc('hour',$3::timestamptz,'UTC')`, p.org, p.device, at).Scan(&hasRows); err != nil || !hasRows {
		t.Fatal(hasRows, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_content SET expires_at=now()-interval '1 second' WHERE organization_id=$1 AND device_id=$2 AND event_id=$3`, p.org, p.device, p.event); err != nil {
		t.Fatal(err)
	}
	assertContentEnvelopeSourceExact(t, p, at, false)
	drainContentEnvelope(t, p, pool)
	assertContentEnvelopeSourceExact(t, p, at, false)
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.shadow_content WHERE organization_id=$1 AND device_id=$2 AND event_id=$3`, p.org, p.device, p.event); err != nil {
		t.Fatal(err)
	}
	assertContentEnvelopeSourceExact(t, p, at, false)
	drainContentEnvelope(t, p, pool)
	if err := p.admin.QueryRow(ctx, `SELECT has_rows FROM public.readmodel_content_hours WHERE organization_id=$1 AND device_id=$2 AND bucket_start=date_trunc('hour',$3::timestamptz,'UTC')`, p.org, p.device, at).Scan(&hasRows); err != nil || hasRows {
		t.Fatal("deleted content survived in summary", hasRows, err)
	}
}

func TestContentEnvelopeRollbackAndRetryKeepDirtyMarker(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	at := contentFixtureTime(t, p)
	ctx := context.Background()
	drainContentEnvelope(t, p, pool)
	seedEnvelopeContent(t, p, at, time.Now().UTC().Add(time.Hour))
	sentinel := errors.New("synthetic failure after content summary publication")
	pass, err := processReadmodelBatchSelected(ctx, pool, p.org, 64, 0, false, "content", func(ctx context.Context, tx pgx.Tx, b []readmodelBucket) error {
		if err := publishContentEnvelopeBuckets(ctx, tx, b); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) || pass.Deferred != 1 || pass.Published != 0 {
		t.Fatal(pass, err)
	}
	var hasRows bool
	var attempts int
	if err := p.admin.QueryRow(ctx, `SELECT h.has_rows,w.attempts FROM public.readmodel_content_hours h JOIN public.readmodel_work w USING(organization_id,device_id,bucket_start)
 WHERE h.organization_id=$1 AND h.device_id=$2 AND h.bucket_start=date_trunc('hour',$3::timestamptz,'UTC') AND w.family='content'`, p.org, p.device, at).Scan(&hasRows, &attempts); err != nil || hasRows || attempts != 1 {
		t.Fatal("partial summary or lost retry", hasRows, attempts, err)
	}
	assertContentEnvelopeSourceExact(t, p, at, true)
	drainContentEnvelope(t, p, pool)
	assertContentEnvelopeSourceExact(t, p, at, true)
}

func TestContentEnvelopePrivateScopeBoundsAndProducer(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	at := contentFixtureTime(t, p)
	var safe bool
	if err := p.admin.QueryRow(ctx, `SELECT NOT has_any_column_privilege($1,'public.readmodel_content_hours','SELECT,INSERT,UPDATE,REFERENCES')
 AND NOT has_any_column_privilege('milvago_projector','public.readmodel_content_hours','SELECT,INSERT,UPDATE,REFERENCES')
 AND NOT has_function_privilege($1,'public.content_hour_empty(uuid,uuid,timestamptz)','EXECUTE')
 AND NOT has_function_privilege('milvago_projector','public.content_hour_empty(uuid,uuid,timestamptz)','EXECUTE')
 AND NOT has_any_column_privilege('milvago_projector','public.shadow_content','SELECT')`, p.a.config.RuntimeRole).Scan(&safe); err != nil || !safe {
		t.Fatal("content authority grew", safe, err)
	}
	for _, statement := range []string{
		`SELECT public.publish_content_hours($1,ARRAY[$2::uuid,$2::uuid],ARRAY[date_trunc('hour',$3::timestamptz,'UTC'),date_trunc('hour',$3::timestamptz,'UTC')])`,
		`SELECT public.publish_content_hours($1,ARRAY[$2::uuid],ARRAY[CASE WHEN $3::timestamptz IS NOT NULL THEN 'infinity'::timestamptz END])`,
		`SELECT public.publish_content_hours($1,ARRAY[$2::uuid,NULL::uuid],ARRAY[date_trunc('hour',$3::timestamptz,'UTC'),date_trunc('hour',$3::timestamptz,'UTC')])`,
	} {
		tx, err := beginReadmodelWork(ctx, pool, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, statement, p.org, p.device, at)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "22023" {
			t.Fatal(statement, err)
		}
		rollbackReadmodelWork(tx)
	}
	owner, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	if _, err := owner.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	_, err = owner.Exec(ctx, `SELECT public.content_hour_empty('d4370000-0000-4000-8000-000000000001',$1,$2)`, p.device, at)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "42501" {
		t.Fatal("foreign tenant accepted", err)
	}
	rollbackReadmodelWork(owner)
	owner, err = p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	if _, err := owner.Exec(ctx, `ALTER TABLE public.shadow_content DISABLE TRIGGER queue_readmodel_change`); err != nil {
		t.Fatal(err)
	}
	if _, err := contentEnvelopeInstalled(ctx, owner); err == nil {
		t.Fatal("disabled producer passed admission")
	}
	rollbackReadmodelWork(owner)
}

func TestContentEnvelopeSnapshotAgeReadOnlyAndExpiryWithoutWrites(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	at := contentFixtureTime(t, p)
	// A transaction begun before publication cannot consume a newer empty header.
	old, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(old)
	drainContentEnvelope(t, p, pool)
	var empty bool
	if err := old.QueryRow(ctx, `SELECT public.retained_content_available($1,$2,$3,$4)`, p.org, p.device, p.event, at).Scan(&empty); err != nil || empty {
		t.Fatal(empty, err)
	}
	var leaves int
	if err := old.QueryRow(ctx, `SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation WHERE l.pid=pg_backend_pid() AND c.relkind='r' AND c.relname LIKE 'shadow_content_d%'`).Scan(&leaves); err != nil || leaves != 1 {
		t.Fatal("older transaction consumed newer cache", leaves, err)
	}
	rollbackReadmodelWork(old)
	seedEnvelopeContent(t, p, at, time.Now().UTC().Add(2*time.Second))
	drainContentEnvelope(t, p, pool)
	// Wait for the stored expiry, rather than mutating either source or summary.
	if _, err := p.admin.Exec(ctx, `SELECT pg_sleep(greatest(0,extract(epoch FROM (max(expires_at)-clock_timestamp())))+.02) FROM public.shadow_content WHERE organization_id=$1 AND device_id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	readonly, err := p.a.db.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(readonly)
	if _, err := readonly.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	if err := readonly.QueryRow(ctx, `SELECT public.retained_content_available($1,$2,$3,$4)`, p.org, p.device, p.event, at).Scan(&empty); err != nil || empty {
		t.Fatal("expired source became available", empty, err)
	}
}

func TestContentEnvelopeConcurrentInsertionAfterPublicationStaysDirty(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	at := contentFixtureTime(t, p)
	drainContentEnvelope(t, p, pool)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start)
 VALUES($1,$2,true,'content',date_trunc('hour',$3::timestamptz,'UTC'))`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	config := p.admin.Config().Copy()
	config.MaxConns = 1
	config.MinConns = 0
	writerPool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer writerPool.Close()
	pidChannel := make(chan uint32, 1)
	done := make(chan error, 1)
	started := false
	pass, err := processReadmodelBatchSelected(ctx, pool, p.org, 64, 0, false, "content", func(work context.Context, tx pgx.Tx, b []readmodelBucket) error {
		if err := publishContentEnvelopeBuckets(work, tx, b); err != nil {
			return err
		}
		started = true
		go func() {
			writer, err := tenantTx(ctx, writerPool, p.org)
			if err != nil {
				done <- err
				return
			}
			defer rollbackReadmodelWork(writer)
			pidChannel <- writer.Conn().PgConn().PID()
			if _, err = writer.Exec(ctx, `INSERT INTO public.shadow_content(organization_id,device_id,event_id,event_occurred_at,encrypted,expires_at)
 VALUES($1,$2,$3,$4,decode('ab','hex'),now()+interval '1 hour')`, p.org, p.device, p.event, at); err == nil {
				err = writer.Commit(ctx)
			}
			done <- err
		}()
		var pid uint32
		select {
		case pid = <-pidChannel:
		case err := <-done:
			done <- err
			return errors.New("writer could not start")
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
			case err := <-done:
				done <- err
				return errors.New("writer escaped publication fence")
			case <-deadline.C:
				return errors.New("writer did not reach publication fence")
			case <-work.Done():
				return work.Err()
			case <-tick.C:
			}
		}
	})
	if started {
		select {
		case writerErr := <-done:
			if writerErr != nil {
				t.Fatal(writerErr)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if err != nil || pass.Published != 1 {
		t.Fatal(pass, err)
	}
	var pending int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND device_id=$2 AND family='content'`, p.org, p.device).Scan(&pending); err != nil || pending != 1 {
		t.Fatal("concurrent content insertion lost its marker", pending, err)
	}
	assertContentEnvelopeSourceExact(t, p, at, true)
	drainContentEnvelope(t, p, pool)
	assertContentEnvelopeSourceExact(t, p, at, true)
}

func TestContentEnvelopeZeroDeviceCascadeAndOldHistoryFallback(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	zero := "00000000-0000-0000-0000-000000000000"
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status) VALUES($1,$2,$3,'','synthetic','1','approved')`, p.org, zero, hash(randomToken())); err != nil {
		t.Fatal(err)
	}
	drainContentEnvelope(t, p, pool)
	var count int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_content_hours WHERE organization_id=$1 AND device_id=$2`, p.org, zero).Scan(&count); err != nil || count == 0 {
		t.Fatal("zero UUID device was skipped by coverage", count, err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.devices WHERE organization_id=$1 AND id=$2`, p.org, zero); err != nil {
		t.Fatal(err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_content_hours WHERE organization_id=$1 AND device_id=$2)
 +(SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND device_id=$2 AND device_scoped)`, p.org, zero).Scan(&count); err != nil || count != 0 {
		t.Fatal("device removal retained derived content metadata", count, err)
	}
	oldAt := time.Now().UTC().Add(-48 * time.Hour)
	for _, family := range []string{"shadow_events", "shadow_content"} {
		if err := prepareFactStorageDay(ctx, p.admin, family, oldAt); err != nil {
			t.Fatal(err)
		}
	}
	old := *p
	if err := p.admin.QueryRow(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity)
 VALUES($1,$2,gen_random_uuid(),$3,'prompt','synthetic-content.example.invalid','browser','synthetic','observed',1,12,'unknown') RETURNING id`, p.org, p.device, oldAt).Scan(&old.event); err != nil {
		t.Fatal(err)
	}
	seedEnvelopeContent(t, &old, oldAt, time.Now().UTC().Add(time.Hour))
	// This is an empty header that would have been published while the hour was current.
	// It must no longer be authoritative after the finite cache window expires.
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_content_hours(organization_id,device_id,bucket_start,built_at,has_rows)
 VALUES($1,$2,date_trunc('hour',$3::timestamptz,'UTC'),$3,false)`, p.org, p.device, oldAt); err != nil {
		t.Fatal(err)
	}
	assertContentEnvelopeSourceExact(t, &old, oldAt, true)
	cutoffHour := time.Now().UTC().Truncate(time.Hour).Add(-27 * time.Hour)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_content_hours(organization_id,device_id,bucket_start,built_at,has_rows)
 SELECT $1,$2,$3::timestamptz+n*interval '1 hour',now(),false FROM generate_series(0,1)n
 ON CONFLICT(organization_id,device_id,bucket_start) DO UPDATE SET built_at=excluded.built_at,has_rows=false`, p.org, p.device, cutoffHour); err != nil {
		t.Fatal(err)
	}
	work, err := beginReadmodelWork(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(work)
	var removed int
	if err := work.QueryRow(ctx, `SELECT public.purge_content_envelopes($1,128)`, p.org).Scan(&removed); err != nil || removed != 2 {
		t.Fatal("content purge changed its inclusive hour boundary", removed, err)
	}
	if err := work.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var expired, live int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FILTER(WHERE bucket_start=$3),count(*) FILTER(WHERE bucket_start=$3::timestamptz+interval '1 hour')
 FROM public.readmodel_content_hours WHERE organization_id=$1 AND device_id=$2`, p.org, p.device, cutoffHour).Scan(&expired, &live); err != nil || expired != 0 || live != 1 {
		t.Fatal(expired, live, err)
	}
	drainContentEnvelope(t, p, pool)
	assertContentEnvelopeSourceExact(t, &old, oldAt, true)
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_content_hours WHERE organization_id=$1 AND bucket_start<date_trunc('hour',now(),'UTC')-interval '26 hours'`, p.org).Scan(&count); err != nil || count != 0 {
		t.Fatal("expired summaries not purged", count, err)
	}
}

func TestContentEnvelopeAdmissionRejectsChangedBodyAndIndexShape(t *testing.T) {
	p, _ := newLegacyOverviewFixture(t)
	ctx := context.Background()
	for _, change := range []string{
		`CREATE OR REPLACE FUNCTION public.content_hour_empty(tenant uuid,device uuid,anchor timestamptz) RETURNS boolean LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS 'BEGIN RETURN true; END'`,
		`DROP INDEX public.shadow_content_envelope_device_time; CREATE INDEX shadow_content_envelope_device_time ON public.shadow_content(organization_id)`,
		`ALTER TABLE public.readmodel_content_hours DROP CONSTRAINT readmodel_content_hours_organization_id_device_id_fkey`,
		`ALTER TABLE public.readmodel_content_hours ALTER COLUMN has_rows TYPE text USING has_rows::text`,
	} {
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if _, err := tx.Exec(ctx, change); err != nil {
			t.Fatal(err)
		}
		if err := requireEventAvailabilityReads(ctx, tx); err == nil && change[0] != 'A' {
			t.Fatal("incompatible content reader/index passed admission")
		}
		if change[0] == 'A' {
			if err := initializeContentEnvelope(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
				t.Fatal("broken deletion dependency was silently adopted")
			}
		}
		rollbackReadmodelWork(tx)
	}
}

func TestContentEnvelopeDenseHourPublishesWithoutScanningAllContent(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	drainContentEnvelope(t, p, pool)
	at := time.Now().UTC().Truncate(time.Hour)
	if _, err := p.admin.Exec(ctx, `WITH facts AS(INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity)
 SELECT $1,$2,md5('synthetic-content-overflow-'||n)::uuid,$3::timestamptz+n*interval '1 microsecond','prompt','synthetic-content.example.invalid','browser','synthetic','observed',1,12,'unknown' FROM generate_series(1,60001)n
 RETURNING organization_id,device_id,id,occurred_at)
 INSERT INTO public.shadow_content(organization_id,device_id,event_id,event_occurred_at,encrypted,expires_at)
 SELECT organization_id,device_id,id,occurred_at,decode('ab','hex'),now()+interval '1 hour' FROM facts`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	pass, err := processReadmodelBatchSelected(ctx, pool, p.org, 64, 0, false, "content", func(work context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
		// This fixture disables index-only scans so heap counters cannot hide a
		// full index-only traversal. The product keeps the optimizer's defaults.
		if _, err := tx.Exec(work, `SET LOCAL enable_indexonlyscan=off`); err != nil {
			return err
		}
		reads := func() int64 {
			var n int64
			if err := tx.QueryRow(work, `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_stat_xact_user_tables WHERE relid IN(SELECT relid FROM pg_partition_tree('public.shadow_content'))`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		initial := reads()
		if err := publishContentEnvelopeBuckets(work, tx, buckets); err != nil {
			return err
		}
		if delta := reads() - initial; delta != 1 {
			t.Errorf("content presence scanned %d source rows", delta)
			return errors.New("content probe did not visit exactly its first source row")
		}
		return nil
	})
	if err != nil || pass.Deferred != 0 || pass.Published != 1 {
		t.Fatal("dense content hour did not publish a bounded presence probe", pass, err)
	}
	// The raw control uses the authorized reader, not the projector. It must not
	// expand the projector's source privileges just to instrument this fixture.
	control, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(control)
	if _, err := control.Exec(ctx, `SET LOCAL enable_indexonlyscan=off`); err != nil {
		t.Fatal(err)
	}
	reads := func() int64 {
		var n int64
		if err := control.QueryRow(ctx, `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_stat_xact_user_tables WHERE relid IN(SELECT relid FROM pg_partition_tree('public.shadow_content'))`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	beforeControl := reads()
	var count int
	if err := control.QueryRow(ctx, `SELECT count(*) FROM public.shadow_content WHERE organization_id=$1 AND device_id=$2 AND event_occurred_at>=$3 AND event_occurred_at<$3::timestamptz+interval '1 hour'`, p.org, p.device, at).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 60001 || reads()-beforeControl < 60001 {
		t.Fatal("content source read oracle missed its full-scan control")
	}
	rollbackReadmodelWork(control)
	var hasRows bool
	if err := p.admin.QueryRow(ctx, `SELECT has_rows FROM public.readmodel_content_hours WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3`, p.org, p.device, at).Scan(&hasRows); err != nil || !hasRows {
		t.Fatal("dense publication incorrectly cached absence", hasRows, err)
	}
	one := *p
	if err := p.admin.QueryRow(ctx, `SELECT md5('synthetic-content-overflow-1')::uuid`).Scan(&one.event); err != nil {
		t.Fatal(err)
	}
	assertContentEnvelopeSourceExact(t, &one, at.Add(time.Microsecond), true)
}

func TestContentEnvelopeOnlineIndexesResumeAndFutureDaysInherit(t *testing.T) {
	p, _ := newLegacyOverviewFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if _, err := p.admin.Exec(ctx, `DROP INDEX public.shadow_content_envelope_device_time,public.readmodel_content_expiry`); err != nil {
		t.Fatal(err)
	}
	if err := initializeRuntimeReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("existing indexes did not resume through online preparation", err)
	}
	future := time.Now().UTC().AddDate(0, 0, 2)
	if err := prepareFactStorageDay(ctx, p.admin, "shadow_content", future); err != nil {
		t.Fatal(err)
	}
	var inherited bool
	if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_inherits h JOIN pg_index i ON i.indexrelid=h.inhrelid
 WHERE h.inhparent='public.shadow_content_envelope_device_time'::regclass AND i.indisvalid AND i.indisready
 AND i.indrelid=to_regclass('milvago_storage.shadow_content_d'||to_char($1::timestamptz AT TIME ZONE 'UTC','YYYYMMDD')))`, future).Scan(&inherited); err != nil || !inherited {
		t.Fatal("future content day missed its source index", inherited, err)
	}
	if installed, err := contentEnvelopeInstalled(ctx, p.admin); err != nil || !installed {
		t.Fatal(installed, err)
	}
}

func TestContentEnvelopeActualRuntimeWorkerPublishesWithoutContentPrivilege(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	connection, err := url.Parse(pool.Config().ConnConfig.ConnString())
	if err != nil {
		t.Fatal(err)
	}
	connection.User = url.UserPassword("milvago_projector", "fixture-projector")
	c := Config{Role: RoleProjector, DatabaseURL: connection.String(), ProjectorRole: "milvago_projector", ProjectorConnections: 2}
	done := make(chan error, 1)
	go func() { done <- RunReadmodelProjector(ctx, c, nil) }()
	// Shut down and join the worker before the fixture's pools are closed.
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("projector did not stop")
		}
	}()
	at := contentFixtureTime(t, p)
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		var published bool
		if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_content_hours h WHERE h.organization_id=$1 AND h.device_id=$2
 AND h.bucket_start=date_trunc('hour',$3::timestamptz,'UTC') AND NOT h.has_rows
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_work w WHERE w.organization_id=h.organization_id AND w.device_id=h.device_id AND w.family='content' AND w.bucket_start=h.bucket_start))`, p.org, p.device, at).Scan(&published); err != nil {
			t.Fatal(err)
		}
		if published {
			break
		}
		select {
		case err := <-done:
			done <- err
			t.Fatal("runtime projector exited before publishing", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	assertContentEnvelopeSourceExact(t, p, at, false)
}
