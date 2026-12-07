package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const presenceHistoryHost = "synthetic-history-base.example.invalid"

func newPresenceHistoryFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool, time.Time) {
	t.Helper()
	p, pool, _ := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	today := time.Now().UTC().Truncate(24 * time.Hour)
	for i, at := range []time.Time{time.Now().UTC().AddDate(0, 0, -30).Add(time.Minute), today.Add(-12 * time.Hour), time.Now().UTC().Add(-time.Minute)} {
		prepareFixtureFactDay(t, p.admin, at)
		seedPresenceReadmodel(t, p, at, 401+i, presenceHistoryHost, "observed", "presence")
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET user_key='synthetic-history-key' WHERE organization_id=$1 AND provider=$2`, p.org, presenceHistoryHost); err != nil {
		t.Fatal(err)
	}
	if pass, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || pass.Published < 2 {
		t.Fatal("history source did not publish", pass, err)
	}
	// Empty days are certified as well; none of their omitted facts can exist.
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_backfills(organization_id,model,day,completed)
 SELECT $1,'presence_v2',d::date,true FROM generate_series($2::timestamptz-interval '30 days',$2::timestamptz,interval '24 hours') d
 ON CONFLICT(organization_id,model,day) DO UPDATE SET completed=true`, p.org, today); err != nil {
		t.Fatal(err)
	}
	return p, pool, today
}

func buildFixtureHistory(t *testing.T, p *projectionFixture, want bool) {
	t.Helper()
	var built bool
	if err := p.admin.QueryRow(context.Background(), `SELECT public.rebuild_presence_history($1,30,90)`, p.org).Scan(&built); err != nil || built != want {
		t.Fatal("history build eligibility changed", built, want, err)
	}
}

func TestPresenceHistoryExactEdgesPrivacyAndDirtyPublication(t *testing.T) {
	p, pool, today := newPresenceHistoryFixture(t)
	ctx := context.Background()
	buildFixtureHistory(t, p, true)
	buildFixtureHistory(t, p, false)
	read := func(cutoff string) {
		t.Helper()
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.identity_retained_after',$1,true)`, cutoff); err != nil {
			t.Fatal(err)
		}
		var exact bool
		if err = tx.QueryRow(ctx, `WITH source AS (
 SELECT count(*) visits,count(DISTINCT device_id) devices,count(DISTINCT user_key) FILTER(WHERE user_key<>'' AND occurred_at>=greatest(statement_timestamp()-interval '90 days',$3::timestamptz)) accounts
 FROM public.shadow_events WHERE organization_id=$1 AND provider=$2 AND detector='presence'
 AND occurred_at>=statement_timestamp()-interval '30 days' AND occurred_at<statement_timestamp()
 ), actual AS (SELECT * FROM public.read_presence_platform_state($1,statement_timestamp()-interval '30 days',statement_timestamp(),90,0,ARRAY[]::text[]) WHERE provider=$2)
 SELECT a.visits=s.visits AND a.devices=s.devices AND a.accounts=s.accounts FROM source s CROSS JOIN actual a`, p.org, presenceHistoryHost, cutoff).Scan(&exact); err != nil || !exact {
			t.Fatal("history base changed partial edges, distinct keys or privacy", cutoff, exact, err)
		}
	}
	read("-infinity")
	read("infinity")
	read(time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano))
	// A late committed insert rejects the old base before its worker runs.
	seedPresenceReadmodel(t, p, today.Add(-11*time.Hour), 405, presenceHistoryHost, "blocked", "presence")
	var ready bool
	if err := p.admin.QueryRow(ctx, `SELECT public.current_presence_history($1,30,90) IS NOT NULL`, p.org).Scan(&ready); err != nil || ready {
		t.Fatal("dirty historical hour reused the old base", ready, err)
	}
	buildFixtureHistory(t, p, false)
	read("-infinity")
	if pass, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || pass.Published != 1 {
		t.Fatal(pass, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT public.current_presence_history($1,30,90) IS NOT NULL`, p.org).Scan(&ready); err != nil || ready {
		t.Fatal("acknowledged late publication did not invalidate its old base", ready, err)
	}
	buildFixtureHistory(t, p, true)
	read("-infinity")
}

func TestPresenceHistoryGenerationRollbackBoundedCollectionAndPhysicalKeyCascade(t *testing.T) {
	p, _, _ := newPresenceHistoryFixture(t)
	ctx := context.Background()
	buildFixtureHistory(t, p, true)
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var generation int64
	if err = tx.QueryRow(ctx, `SELECT generation FROM public.readmodel_presence_history_epochs WHERE organization_id=$1`, p.org).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT public.bump_presence_history($1)`, p.org); err != nil {
		t.Fatal(err)
	}
	var firstTID, secondTID string
	if err = tx.QueryRow(ctx, `SELECT ctid::text FROM public.readmodel_presence_history_epochs WHERE organization_id=$1`, p.org).Scan(&firstTID); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT public.bump_presence_history($1)`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = tx.QueryRow(ctx, `SELECT ctid::text FROM public.readmodel_presence_history_epochs WHERE organization_id=$1`, p.org).Scan(&secondTID); err != nil || firstTID != secondTID {
		t.Fatal("one transaction rewrote its epoch before any intervening build", firstTID, secondTID, err)
	}
	var built bool
	if err = tx.QueryRow(ctx, `SELECT public.rebuild_presence_history($1,30,90)`, p.org).Scan(&built); err != nil || !built {
		t.Fatal(built, err)
	}
	if _, err = tx.Exec(ctx, `SELECT public.bump_presence_history($1)`, p.org); err != nil {
		t.Fatal(err)
	}
	var invalid bool
	if err = tx.QueryRow(ctx, `SELECT public.current_presence_history($1,30,90) IS NULL AND generation=$2+2 FROM public.readmodel_presence_history_epochs WHERE organization_id=$1`, p.org, generation).Scan(&invalid); err != nil || !invalid {
		t.Fatal("second mutation in the builder transaction escaped invalidation", invalid, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `SELECT public.bump_presence_history($1)`, p.org); err != nil {
		t.Fatal(err)
	}
	buildFixtureHistory(t, p, true)
	if _, err = p.admin.Exec(ctx, `SELECT public.bump_presence_history($1)`, p.org); err != nil {
		t.Fatal(err)
	}
	// Two retained builds are the hard staging limit, even when invalidated again.
	buildFixtureHistory(t, p, false)
	var before, after, removed, totalBefore, totalAfter int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FILTER(WHERE k.provider=$2),count(*) FROM public.readmodel_presence_history_keys k JOIN public.readmodel_presence_history h ON h.organization_id=k.organization_id AND h.current_build=k.build WHERE k.organization_id=$1`, p.org, presenceHistoryHost).Scan(&before, &totalBefore); err != nil || before != 1 {
		t.Fatal(before, err)
	}
	for pass := 0; pass < 8; pass++ {
		if err = p.admin.QueryRow(ctx, `SELECT public.purge_presence_history($1,1)`, p.org).Scan(&removed); err != nil || removed > 1 || removed < 0 {
			t.Fatal("history collector exceeded its transaction bound", removed, err)
		}
		if removed == 0 {
			break
		}
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FILTER(WHERE k.provider=$2),count(*) FROM public.readmodel_presence_history_keys k JOIN public.readmodel_presence_history h ON h.organization_id=k.organization_id AND h.current_build=k.build WHERE k.organization_id=$1`, p.org, presenceHistoryHost).Scan(&after, &totalAfter); err != nil || after != before || totalAfter != totalBefore {
		t.Fatal("collector removed a published key", before, after, err)
	}
	buildFixtureHistory(t, p, true)
	// The snapshot fixture can also occupy yesterday during the first two UTC
	// hours. Erasing one provider must preserve every unrelated private key.
	var unrelatedBefore, unrelatedAfter int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_presence_history_keys WHERE organization_id=$1 AND provider<>$2`, p.org, presenceHistoryHost).Scan(&unrelatedBefore); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.readmodel_presence_account_days WHERE organization_id=$1 AND provider=$2`, p.org, presenceHistoryHost); err != nil {
		t.Fatal(err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FILTER(WHERE provider=$2),count(*) FILTER(WHERE provider<>$2) FROM public.readmodel_presence_history_keys WHERE organization_id=$1`, p.org, presenceHistoryHost).Scan(&after, &unrelatedAfter); err != nil || after != 0 || unrelatedAfter != unrelatedBefore {
		t.Fatal("physical source key erasure retained a history copy", after, err)
	}
}

func TestPresenceHistoryPrivateAuthorityAndScope(t *testing.T) {
	p, pool, _ := newPresenceHistoryFixture(t)
	ctx := context.Background()
	for _, principal := range []*pgxpool.Pool{p.a.db, pool} {
		for _, query := range []string{`SELECT * FROM public.readmodel_presence_history_keys`, `SELECT public.current_presence_history($1,30,90)`, `SELECT public.rebuild_presence_history($1,30,90)`} {
			var args []any
			if query != `SELECT * FROM public.readmodel_presence_history_keys` {
				args = []any{p.org}
			}
			if _, err := principal.Exec(ctx, query, args...); err == nil {
				t.Fatal("private history escaped owner-only publication", query)
			}
		}
	}
	for _, query := range []string{`SELECT public.bump_presence_history($1)`, `SELECT public.purge_presence_history($1,1)`} {
		if _, err := p.a.db.Exec(ctx, query, p.org); err == nil {
			t.Fatal("API acquired history mutation authority", query)
		}
		tx, err := tenantTx(ctx, pool, p.org)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, query, "00000000-0000-4000-8000-000000000001"); err == nil {
			t.Fatal("projector crossed history organization scope", query)
		}
		_ = tx.Rollback(ctx)
	}
}

func TestPresenceHistoryRejectsPolicyExpiryDayRolloverAndIncompleteCoverage(t *testing.T) {
	p, _, today := newPresenceHistoryFixture(t)
	ctx := context.Background()
	buildFixtureHistory(t, p, true)
	for _, mutation := range []string{
		`UPDATE public.readmodel_presence_history SET retention_days=29 WHERE organization_id=$1`,
		`UPDATE public.readmodel_presence_history SET identity_days=7 WHERE organization_id=$1`,
		`UPDATE public.readmodel_presence_history SET valid_until=clock_timestamp()-interval '1 microsecond' WHERE organization_id=$1`,
		`UPDATE public.readmodel_presence_history SET day_start=day_start-interval '24 hours' WHERE organization_id=$1`,
	} {
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, mutation, p.org); err != nil {
			t.Fatal(err)
		}
		var rejected bool
		if err = tx.QueryRow(ctx, `SELECT public.current_presence_history($1,30,90) IS NULL`, p.org).Scan(&rejected); err != nil || !rejected {
			t.Fatal("history reused an incompatible policy, day or expiry", mutation, rejected, err)
		}
		_ = tx.Rollback(ctx)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.readmodel_backfills WHERE organization_id=$1 AND model='presence_v2' AND day=$2::date`, p.org, today.AddDate(0, 0, -2)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `SELECT public.bump_presence_history($1)`, p.org); err != nil {
		t.Fatal(err)
	}
	buildFixtureHistory(t, p, false)
	for _, limit := range []int{0, -1, 5001, 2147483647} {
		if _, err := p.admin.Exec(ctx, `SELECT public.purge_presence_history($1,$2)`, p.org, limit); err == nil {
			t.Fatal("history collector accepted an unbounded or invalid limit", limit)
		}
	}
}

func TestPresenceHistoryMigrationRejectsMissingErasureDependency(t *testing.T) {
	p, _, _ := newPresenceHistoryFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var constraint string
	if err = tx.QueryRow(ctx, `SELECT conname FROM pg_constraint WHERE conrelid='public.readmodel_presence_history_keys'::regclass AND confrelid='public.readmodel_presence_account_days'::regclass AND contype='f'`).Scan(&constraint); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `ALTER TABLE public.readmodel_presence_history_keys DROP CONSTRAINT `+pgx.Identifier{constraint}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = initializePresenceHistory(ctx, tx, p.a.config.RuntimeRole); err == nil {
		t.Fatal("migration silently reused a private key store without physical erasure cascade")
	}
}

func TestPresenceHistoryLateInvalidationFailureRollsBackPublicationAndKeyCascade(t *testing.T) {
	p, pool, today := newPresenceHistoryFixture(t)
	ctx := context.Background()
	buildFixtureHistory(t, p, true)
	var before int64
	var unrelatedBefore int
	if err := p.admin.QueryRow(ctx, `SELECT generation,(SELECT count(*) FROM public.readmodel_presence_history_keys WHERE organization_id=$1 AND provider<>$2) FROM public.readmodel_presence_history_epochs WHERE organization_id=$1`, p.org, presenceHistoryHost).Scan(&before, &unrelatedBefore); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_history_epoch_failure() RETURNS trigger LANGUAGE plpgsql AS $failure$
 BEGIN RAISE EXCEPTION 'synthetic history epoch failure'; END $failure$;
 REVOKE ALL ON FUNCTION public.synthetic_history_epoch_failure() FROM PUBLIC;
 CREATE TRIGGER synthetic_history_epoch_failure BEFORE INSERT OR UPDATE ON public.readmodel_presence_history_epochs
 FOR EACH ROW EXECUTE FUNCTION public.synthetic_history_epoch_failure()`); err != nil {
		t.Fatal(err)
	}
	seedPresenceReadmodel(t, p, today.Add(-10*time.Hour), 406, presenceHistoryHost, "observed", "presence")
	if pass, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err == nil || pass.Published != 0 || pass.Deferred != 1 {
		t.Fatal("sixth command failure acknowledged a partial historical publication", pass, err)
	}
	var unchanged bool
	if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT generation=$2 FROM public.readmodel_presence_history_epochs WHERE organization_id=$1)
 AND (SELECT count(*)=1 FROM public.readmodel_presence_history_keys WHERE organization_id=$1 AND provider=$3)
 AND (SELECT count(*)=$5 FROM public.readmodel_presence_history_keys WHERE organization_id=$1 AND provider<>$3)
 AND (SELECT coalesce(sum(visits),0)=1 FROM public.readmodel_presence_days WHERE organization_id=$1 AND provider=$3 AND bucket_start=$4::timestamptz-interval '24 hours')`, p.org, before, presenceHistoryHost, today, unrelatedBefore).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("failed invalidation leaked a generation, daily count or physical key cascade", unchanged, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER synthetic_history_epoch_failure ON public.readmodel_presence_history_epochs`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_work SET available_at=clock_timestamp() WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || pass.Published != 1 {
		t.Fatal("failed historical publication could not retry", pass, err)
	}
}

func TestPresenceHistoryDeviceErasureCascadesEveryGeneration(t *testing.T) {
	p, _, _ := newPresenceHistoryFixture(t)
	ctx := context.Background()
	buildFixtureHistory(t, p, true)
	if _, err := p.admin.Exec(ctx, `SELECT public.bump_presence_history($1)`, p.org); err != nil {
		t.Fatal(err)
	}
	buildFixtureHistory(t, p, true)
	// Erase this device's source facts first, as required by their restrictive FKs.
	// Do not run the projector: derived rows must still exercise device cascades.
	for _, statement := range []string{
		`DELETE FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2`,
		`DELETE FROM public.events WHERE organization_id=$1 AND device_id=$2`,
	} {
		if _, err := p.admin.Exec(ctx, statement, p.org, p.device); err != nil {
			t.Fatal(err)
		}
	}
	var generations, keys int
	if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(DISTINCT build) FROM public.readmodel_presence_history_rows WHERE organization_id=$1 AND device_id=$2),
 (SELECT count(*) FROM public.readmodel_presence_history_keys WHERE organization_id=$1 AND device_id=$2)`, p.org, p.device).Scan(&generations, &keys); err != nil || generations < 2 || keys == 0 {
		t.Fatal("fixture lacks retained historical generations or private keys before device cascade", generations, keys, err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.devices WHERE organization_id=$1 AND id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	var erased bool
	if err := p.admin.QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT 1 FROM public.readmodel_presence_history_rows WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_presence_history_keys WHERE organization_id=$1)
 AND public.current_presence_history($1,30,90) IS NULL`, p.org).Scan(&erased); err != nil || !erased {
		t.Fatal("device erasure retained or republished a private historical generation", erased, err)
	}
}

func TestPresenceHistoryConcurrentKeyErasureDiscardsStagingAndPublishesExactFallback(t *testing.T) {
	p, _, _ := newPresenceHistoryFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	buildFixtureHistory(t, p, true)
	var unrelatedBefore int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_presence_history_keys WHERE organization_id=$1 AND provider<>$2`, p.org, presenceHistoryHost).Scan(&unrelatedBefore); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `SELECT public.bump_presence_history($1)`, p.org); err != nil {
		t.Fatal(err)
	}
	publisher, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.Close(context.Background())
	observer, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close(context.Background())
	if _, err = publisher.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, p.org); err != nil {
		t.Fatal(err)
	}
	eraser, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer eraser.Rollback(context.Background())
	if _, err = eraser.Exec(ctx, `DELETE FROM public.readmodel_presence_account_days WHERE organization_id=$1 AND provider=$2`, p.org, presenceHistoryHost); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		published bool
		err       error
	}
	finished := make(chan outcome, 1)
	done := make(chan struct{})
	defer func() {
		cancel()
		_ = eraser.Rollback(context.Background())
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("history publication did not stop after fixture cancellation")
		}
	}()
	go func() {
		defer close(done)
		var result outcome
		result.err = publisher.QueryRow(ctx, `SELECT public.rebuild_presence_platform_snapshot($1,90)`, p.org).Scan(&result.published)
		finished <- result
	}()
	var waiting bool
	for !waiting {
		select {
		case result := <-finished:
			t.Fatal("staging did not reach its source key fence", result)
		case <-ctx.Done():
			t.Fatal("staging did not wait for key erasure", ctx.Err())
		default:
			if err = observer.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock')`, int64(publisher.PgConn().PID())).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if !waiting {
				time.Sleep(5 * time.Millisecond)
			}
		}
	}
	// The publisher must not own the root header while waiting on a source FK.
	// Otherwise this invalidation and source erasure would form a deadlock.
	if _, err = eraser.Exec(ctx, `UPDATE public.shadow_events SET user_key='' WHERE organization_id=$1 AND provider=$2`, p.org, presenceHistoryHost); err != nil {
		t.Fatal("source erasure deadlocked with history staging", err)
	}
	if err = eraser.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-finished:
		if result.err != nil || !result.published {
			t.Fatal("concurrent erasure prevented exact fallback publication", result)
		}
	case <-ctx.Done():
		t.Fatal("history staging did not resume after erasure", ctx.Err())
	}
	var exact bool
	if err = p.admin.QueryRow(ctx, `SELECT coalesce((SELECT (x->>'visits')::integer=3 AND (x->>'accounts')::integer=0
 FROM public.readmodel_presence_snapshots h CROSS JOIN LATERAL jsonb_array_elements(h.payload) x
 WHERE h.organization_id=$1 AND x->>'provider'=$2),false)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_presence_history_keys WHERE organization_id=$1 AND provider=$2)
 AND (SELECT count(*)=$3 FROM public.readmodel_presence_history_keys WHERE organization_id=$1 AND provider<>$2)
 AND public.current_presence_history($1,30,90) IS NULL`, p.org, presenceHistoryHost, unrelatedBefore).Scan(&exact); err != nil || !exact {
		t.Fatal("concurrent key erasure reappeared through a staged or published result", exact, err)
	}
}

func TestPresenceHistoryShortIdentityWindowKeepsItsOwnPartialDayEdge(t *testing.T) {
	p, pool, today := newPresenceHistoryFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=configuration||'{"identity_link_days":7}'::jsonb WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	host := "synthetic-history-identity-edge.example.invalid"
	day := today.AddDate(0, 0, -7)
	prepareFixtureFactDay(t, p.admin, day)
	seedPresenceReadmodel(t, p, day, 407, host, "observed", "presence")
	seedPresenceReadmodel(t, p, day.Add(24*time.Hour-time.Microsecond), 408, host, "observed", "presence")
	if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET user_key=id::text WHERE organization_id=$1 AND provider=$2`, p.org, host); err != nil {
		t.Fatal(err)
	}
	if pass, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || pass.Published != 2 {
		t.Fatal(pass, err)
	}
	if _, err := p.admin.Exec(ctx, `SELECT public.rebuild_presence_account_hours($1,array_agg(b.device_id ORDER BY b.device_id,b.bucket_start),array_agg(b.bucket_start ORDER BY b.device_id,b.bucket_start),7)
 FROM public.readmodel_presence_buckets b WHERE b.organization_id=$1 GROUP BY date_trunc('day',b.bucket_start,'UTC')`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `SELECT public.rebuild_presence_account_days($1,ARRAY[$2::uuid],b.bucket_start,7)
 FROM public.readmodel_presence_day_buckets b WHERE b.organization_id=$1 AND b.device_id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	var built bool
	if err := p.admin.QueryRow(ctx, `SELECT public.rebuild_presence_history($1,30,7)`, p.org).Scan(&built); err != nil || !built {
		t.Fatal("short-identity base did not build", built, err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.identity_retained_after','-infinity',true)`); err != nil {
		t.Fatal(err)
	}
	var exact bool
	if err := tx.QueryRow(ctx, `
 SELECT a.visits=2 AND a.accounts=1 AND public.current_presence_history($1,30,7) IS NOT NULL
 FROM public.read_presence_platform_state($1,statement_timestamp()-interval '30 days',statement_timestamp(),7,0,ARRAY[]::text[]) a WHERE a.provider=$2`, p.org, host).Scan(&exact); err != nil || !exact {
		t.Fatal("business base omitted the distinct partial identity day or kept its expired key", exact, err)
	}
}

func TestPresenceHistoryConcurrentCollectorsSkipBusyHeaderAndKeepCurrentBuild(t *testing.T) {
	p, _, _ := newPresenceHistoryFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	buildFixtureHistory(t, p, true)
	if _, err := p.admin.Exec(ctx, `SELECT public.bump_presence_history($1)`, p.org); err != nil {
		t.Fatal(err)
	}
	buildFixtureHistory(t, p, true)
	var oldRows, currentRows int
	counts := `SELECT
 (SELECT count(*) FROM public.readmodel_presence_history_keys k WHERE k.organization_id=$1 AND k.build IS DISTINCT FROM h.current_build)
 +(SELECT count(*) FROM public.readmodel_presence_history_rows r WHERE r.organization_id=$1 AND r.build IS DISTINCT FROM h.current_build),
 (SELECT count(*) FROM public.readmodel_presence_history_keys k WHERE k.organization_id=$1 AND k.build=h.current_build)
 +(SELECT count(*) FROM public.readmodel_presence_history_rows r WHERE r.organization_id=$1 AND r.build=h.current_build)
 FROM public.readmodel_presence_history h WHERE h.organization_id=$1`
	if err := p.admin.QueryRow(ctx, counts, p.org).Scan(&oldRows, &currentRows); err != nil || oldRows < 2 || currentRows < 2 {
		t.Fatal("collector fixture did not retain two nonempty generations", oldRows, currentRows, err)
	}
	second, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close(context.Background())
	if _, err = second.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, p.org); err != nil {
		t.Fatal(err)
	}
	first, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Rollback(context.Background())
	var removed int
	if err = first.QueryRow(ctx, `SELECT public.purge_presence_history($1,1)`, p.org).Scan(&removed); err != nil || removed != 1 {
		t.Fatal(removed, err)
	}
	probe, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	if err = second.QueryRow(probe, `SELECT public.purge_presence_history($1,5000)`, p.org).Scan(&removed); err != nil || removed != 0 {
		t.Fatal("second collector waited on another collector's child or header lock", removed, err)
	}
	if err = first.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = second.QueryRow(ctx, `SELECT public.purge_presence_history($1,5000)`, p.org).Scan(&removed); err != nil || removed != oldRows-1 {
		t.Fatal("collector did not resume with only the retired generation", removed, oldRows, err)
	}
	var oldAfter, currentAfter int
	if err = p.admin.QueryRow(ctx, counts, p.org).Scan(&oldAfter, &currentAfter); err != nil || oldAfter != 0 || currentAfter != currentRows {
		t.Fatal("concurrent collection changed the published generation", oldAfter, currentAfter, currentRows, err)
	}
}

func TestPresenceHistoryCollectionRetiresExpiredOrPolicyObsoleteActiveBuild(t *testing.T) {
	for _, reason := range []string{"expired", "long_retention"} {
		t.Run(reason, func(t *testing.T) {
			p, pool, _ := newPresenceHistoryFixture(t)
			ctx := context.Background()
			buildFixtureHistory(t, p, true)
			if reason == "long_retention" {
				if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=365 WHERE organization_id=$1`, p.org); err != nil {
					t.Fatal(err)
				}
				if published, err := refreshCurrentPresenceSnapshot(ctx, pool, p.org); err != nil || !published {
					t.Fatal("long retention did not publish the current presence window", published, err)
				}
				var current bool
				if err := p.admin.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM public.readmodel_presence_snapshots
 WHERE organization_id=$1 AND retention_days=365 AND window_days=31 AND source_snapshot IS NOT NULL)`, p.org).Scan(&current); err != nil || !current {
					t.Fatal("long retention lost its policy binding or current window", current, err)
				}
			} else {
				if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_presence_history SET valid_until='-infinity' WHERE organization_id=$1`, p.org); err != nil {
					t.Fatal(err)
				}
				if _, err := p.admin.Exec(ctx, `SELECT public.purge_presence_history($1,5000)`, p.org); err != nil {
					t.Fatal(err)
				}
			}
			var collected bool
			if err := p.admin.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM public.readmodel_presence_history WHERE organization_id=$1 AND current_build IS NULL AND built_xid IS NULL)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_presence_history_keys WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_presence_history_rows WHERE organization_id=$1)
 AND (SELECT count(*)=3 FROM public.shadow_events WHERE organization_id=$1 AND provider=$2)`, p.org, presenceHistoryHost).Scan(&collected); err != nil || !collected {
				t.Fatal("obsolete active build outlived its policy or collection deleted source facts", collected, err)
			}
		})
	}
}

func TestPresenceHistoryReadinessRejectsMissingTenantProtection(t *testing.T) {
	p, pool, _ := newPresenceHistoryFixture(t)
	ctx := context.Background()
	ready := func(want bool) {
		t.Helper()
		var actual bool
		if err := pool.QueryRow(ctx, `SELECT public.readmodel_projector_ready($1)`, runtimeSchemaVersion).Scan(&actual); err != nil || actual != want {
			t.Fatal("history readiness accepted missing tenant protection", actual, want, err)
		}
	}
	ready(true)
	for _, name := range []string{"readmodel_presence_history_epochs", "readmodel_presence_history", "readmodel_presence_history_rows", "readmodel_presence_history_keys"} {
		relation := pgx.Identifier{"public", name}.Sanitize()
		if _, err := p.admin.Exec(ctx, `ALTER TABLE `+relation+` DISABLE ROW LEVEL SECURITY`); err != nil {
			t.Fatal(err)
		}
		ready(false)
		if _, err := p.admin.Exec(ctx, `ALTER TABLE `+relation+` ENABLE ROW LEVEL SECURITY`); err != nil {
			t.Fatal(err)
		}
		ready(true)
	}
}
