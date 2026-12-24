package app

import (
	"context"
	"testing"
	"time"
)

func TestReadmodelWorkerSnapshotLargeLiveBacklog(t *testing.T) {
	p, _, _ := newPresenceSnapshotFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := p.admin.Exec(ctx, `INSERT INTO devices(id,organization_id,credential_hash,hostname,platform,version,status)
 SELECT ('db710000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$1,sha256($2::bytea||convert_to(n::text,'UTF8')),
 'Synthetic live backlog','test','0.7.0','approved' FROM generate_series(1,5001) input(n)`, p.org, hash(randomToken())); err != nil {
		t.Fatal(err)
	}
	queue := func() {
		t.Helper()
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start)
 SELECT organization_id,id,true,'shadow',date_trunc('hour',statement_timestamp(),'UTC')
 FROM devices WHERE organization_id=$1 AND id>='db710000-0000-4000-8000-000000000001'
 AND id<='db710000-0000-4000-8000-000000005001'`, p.org); err != nil {
			t.Fatal(err)
		}
	}
	publish := func(identityDays int, want bool) {
		t.Helper()
		var published bool
		if err := p.admin.QueryRow(ctx, `SELECT public.rebuild_presence_platform_snapshot($1,$2)`, p.org, identityDays).Scan(&published); err != nil || published != want {
			t.Fatal("live-backlog snapshot publication did not respect its current-state boundary", published, want, err)
		}
	}
	queue()
	// First preparation must still leave a broad, uninitialized migration
	// backlog to its restricted publisher rather than reconstructing it twice.
	publish(90, false)
	if _, err := p.admin.Exec(ctx, `DELETE FROM readmodel_work WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	publish(90, true)
	queue()
	// Represent an ordinary expired cache without waiting out its four-second
	// lifetime. Its previous policy, payload and source visibility remain intact.
	if _, err := p.admin.Exec(ctx, `UPDATE readmodel_presence_snapshots SET valid_until=clock_timestamp()-interval '1 millisecond'
 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	publish(90, true)
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	var ready bool
	var visits int
	err = tx.QueryRow(ctx, `SELECT public.current_presence_ready($1,90,false),
 (SELECT visits FROM public.read_current_presence_platforms($1,90,0,ARRAY[]::text[]) WHERE provider=$2)`, p.org, snapshotFixtureHost).Scan(&ready, &visits)
	rollbackReadmodelWork(tx)
	if err != nil || !ready || visits != 2 {
		t.Fatal("live backlog replaced current inventory with an unavailable or inexact result", ready, visits, err)
	}
	var pending int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_work WHERE organization_id=$1`, p.org).Scan(&pending); err != nil || pending != 5001 {
		t.Fatal("cache refresh acknowledged or discarded its unrelated durable work", pending, err)
	}
	// Expiry cleanup removes cached rows and source visibility, but must not
	// turn a running instance back into uninitialized historical coverage.
	if _, err = p.admin.Exec(ctx, `UPDATE readmodel_presence_snapshots SET valid_until=clock_timestamp()-interval '1 millisecond'
 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	var cleared int
	if err = p.admin.QueryRow(ctx, `SELECT public.purge_presence_snapshot($1)`, p.org).Scan(&cleared); err != nil || cleared != 1 {
		t.Fatal("synthetic expired cache was not cleaned", cleared, err)
	}
	publish(90, true)
	if _, err = p.admin.Exec(ctx, `UPDATE readmodel_presence_snapshots SET valid_until=clock_timestamp()-interval '1 millisecond'
 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_slow_snapshot_renewal() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN IF coalesce(current_setting('milvago.synthetic_snapshot_delay',true),'')<>'done' THEN
 PERFORM set_config('milvago.synthetic_snapshot_delay','done',true); PERFORM pg_sleep(4.1); END IF; RETURN NULL; END $f$;
 CREATE TRIGGER synthetic_slow_snapshot_renewal BEFORE DELETE ON public.readmodel_presence_snapshot_rows
 FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_slow_snapshot_renewal()`); err != nil {
		t.Fatal(err)
	}
	publish(90, false)
	var retriable bool
	if err = p.admin.QueryRow(ctx, `SELECT published_once AND valid_until='-infinity' FROM readmodel_presence_snapshots WHERE organization_id=$1`, p.org).Scan(&retriable); err != nil || !retriable {
		t.Fatal("a slow renewal erased its independent progress state", retriable, err)
	}
	if _, err = p.admin.Exec(ctx, `DROP TRIGGER synthetic_slow_snapshot_renewal ON public.readmodel_presence_snapshot_rows;
 DROP FUNCTION public.synthetic_slow_snapshot_renewal()`); err != nil {
		t.Fatal(err)
	}
	publish(90, true)
	// Policy changes and erasure must actively rebuild under current authority
	// too. Progress is a scheduling hint, never permission to serve old data.
	publish(91, true)
	publish(90, true)
	if _, err = p.admin.Exec(ctx, `UPDATE settings SET retention_days=29 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	publish(90, true)
	for _, query := range []string{
		`UPDATE settings SET retention_days=30 WHERE organization_id=$1`,
		`UPDATE readmodel_presence_snapshots SET valid_until=clock_timestamp()-interval '1 millisecond' WHERE organization_id=$1`,
		`SELECT public.purge_presence_snapshot($1)`,
	} {
		if _, err = p.admin.Exec(ctx, query, p.org); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM shadow_events WHERE organization_id=$1 AND provider=$2`, p.org, snapshotFixtureHost); err != nil {
		t.Fatal(err)
	}
	var erased bool
	if err = p.admin.QueryRow(ctx, `SELECT published_once AND source_snapshot IS NULL AND payload='[]'::jsonb AND valid_until='-infinity'
 FROM readmodel_presence_snapshots WHERE organization_id=$1`, p.org).Scan(&erased); err != nil || !erased {
		t.Fatal("erasure after expiry cleanup retained readable cached data", erased, err)
	}
	var stale int
	if err = p.admin.QueryRow(ctx, `SELECT coalesce(sum(visits),0)::integer FROM readmodel_presence_hours
 WHERE organization_id=$1 AND provider=$2`, p.org, snapshotFixtureHost).Scan(&stale); err != nil || stale != 2 {
		t.Fatal("erasure fixture no longer exercises stale private aggregates", stale, err)
	}
	publish(90, true)
	tx, err = tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	err = tx.QueryRow(ctx, `SELECT count(*) FROM public.read_current_presence_platforms($1,90,0,ARRAY[]::text[]) WHERE provider=$2`, p.org, snapshotFixtureHost).Scan(&stale)
	rollbackReadmodelWork(tx)
	if err != nil || stale != 0 {
		t.Fatal("live-backlog reconstruction revived erased presence from private aggregates", stale, err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE readmodel_presence_snapshots SET published_once=false,as_of='-infinity',valid_until='-infinity',
 payload='[]',expirations='{}',source_snapshot=NULL,row_store=false WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE readmodel_work SET family='health' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	// Another source family's queue must not block initial presence readiness.
	publish(90, true)
}

func TestReadmodelWorkerSnapshotInitialQueueProbeOnly(t *testing.T) {
	p, _, _ := newPresenceSnapshotFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	// A one-day policy has no closed-day history to check. Only the initial
	// publication gate needs to read the queue on a fresh cache hit.
	for _, q := range []string{
		`UPDATE public.settings SET retention_days=1 WHERE organization_id=$1`,
		`DELETE FROM public.readmodel_work WHERE organization_id=$1`,
		`INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start)
   SELECT $1, ('db710000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,true,'shadow',
    date_trunc('hour',statement_timestamp(),'UTC') - interval '48 hours'
   FROM generate_series(1,5000) input(n)`,
	} {
		if _, err = tx.Exec(ctx, q, p.org); err != nil {
			t.Fatal(err)
		}
	}
	reads := func() int64 {
		t.Helper()
		var count int64
		if e := tx.QueryRow(ctx, `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint
   FROM pg_catalog.pg_stat_xact_user_tables WHERE schemaname='milvago_storage' AND starts_with(relname,'readmodel_work_h')`).Scan(&count); e != nil {
			t.Fatal(e)
		}
		return count
	}
	refresh := func(want bool) {
		t.Helper()
		var got bool
		if e := tx.QueryRow(ctx, `SELECT public.rebuild_presence_platform_snapshot($1,90)`, p.org).Scan(&got); e != nil || got != want {
			t.Fatal("unexpected snapshot publication", got, want, e)
		}
	}
	before := reads()
	refresh(true)
	first := reads()
	if first-before < 5000 {
		t.Fatal("missing initial queue probe", first-before)
	}
	refresh(false)
	if delta := reads() - first; delta != 0 {
		t.Fatal("fresh snapshot repeated the initial queue probe", delta)
	}
}

func TestReadmodelWorkerSnapshotRenewalOverlap(t *testing.T) {
	p, _, _ := newPresenceSnapshotFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	publishFixtureSnapshot(t, p)
	// A slow publication can finish just before the old two-second
	// midpoint. Waiting another coordinator tick can then exhaust the TTL.
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_presence_snapshots
 SET as_of=statement_timestamp()-interval '1600 milliseconds',
 valid_until=statement_timestamp()+interval '2400 milliseconds' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	var renewed bool
	if err := p.admin.QueryRow(ctx, `SELECT public.rebuild_presence_platform_snapshot($1,90)`, p.org).Scan(&renewed); err != nil || !renewed {
		t.Fatal("publisher skipped renewal with only 2400 milliseconds of coverage left", err)
	}
	var bounded bool
	if err := p.admin.QueryRow(ctx, `SELECT valid_until>statement_timestamp() AND valid_until<=as_of+interval '4 seconds'
  AND published_once AND source_snapshot IS NOT NULL FROM public.readmodel_presence_snapshots WHERE organization_id=$1`, p.org).Scan(&bounded); err != nil || !bounded {
		t.Fatal("early renewal exceeded the original snapshot lifetime", err)
	}
}
