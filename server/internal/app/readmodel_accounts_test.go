package app

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newPrivateReadmodelAccountsFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newRestrictedProjectorFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = initializeReadmodelAccounts(ctx, tx, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return p, pool
}

func TestReadmodelWorkerPrivateAccountsReusePrivatePlansWhilePruningTemporalSource(t *testing.T) {
	p, pool, at := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	prepareFixtureFactDay(t, p.admin, at.AddDate(0, 0, -10))
	prepareFixtureFactDay(t, p.admin, at.AddDate(0, 0, 10))
	day := at.UTC().Truncate(24 * time.Hour)
	for pass := range 8 {
		tx, err := tenantTx(ctx, pool, p.org)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer rollbackReadmodelWork(tx)
			if _, err = tx.Exec(ctx, `SET LOCAL plan_cache_mode=force_generic_plan; SET LOCAL jit=on`); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `SELECT public.rebuild_presence_account_hours($1,$2,$3,90)`, p.org, []string{p.device}, []time.Time{at.Truncate(time.Hour)}); err != nil {
				t.Fatal("parameter-specific source publication failed", pass, err)
			}
			if _, err = tx.Exec(ctx, `SELECT public.rebuild_presence_account_days($1,$2,$3,90)`, p.org, []string{p.device}, day); err != nil {
				t.Fatal(err)
			}
			var mode, jit string
			if err = tx.QueryRow(ctx, `SELECT current_setting('plan_cache_mode'),current_setting('jit')`).Scan(&mode, &jit); err != nil || mode != "force_generic_plan" || jit != "on" {
				t.Fatal("private publication leaked its planning settings", pass, mode, jit, err)
			}
			var locks int
			if err = tx.QueryRow(ctx, `SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation
 WHERE l.pid=pg_backend_pid() AND l.mode='AccessShareLock' AND c.relkind IN ('r','p') AND c.relname LIKE 'shadow_events%'`).Scan(&locks); err != nil || locks > 2 {
				t.Fatal("generic private plans opened unrelated temporal leaves", pass, locks, err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}()
	}
	var keys int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_presence_account_days WHERE organization_id=$1`, p.org).Scan(&keys); err != nil || keys != 1 {
		t.Fatal("plan reuse changed the exact retained account set", keys, err)
	}
}

func TestReadmodelWorkerPrivateAccountsRemoveEmptyPresenceSetsButKeepAnonymousPresenceReady(t *testing.T) {
	p, pool, _ := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE shadow_events SET detector='network' WHERE organization_id=$1 AND provider=$2`, p.org, snapshotFixtureHost); err != nil {
		t.Fatal(err)
	}
	if pass, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || pass.Published != 1 {
		t.Fatal(pass, err)
	}
	var headers, keys int
	check := func(wantHeaders, wantKeys int) {
		t.Helper()
		if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM readmodel_presence_account_buckets WHERE organization_id=$1)+(SELECT count(*) FROM readmodel_presence_account_day_buckets WHERE organization_id=$1),
 (SELECT count(*) FROM readmodel_presence_account_hours WHERE organization_id=$1)+(SELECT count(*) FROM readmodel_presence_account_days WHERE organization_id=$1)`, p.org).Scan(&headers, &keys); err != nil || headers != wantHeaders || keys != wantKeys {
			t.Fatal("private presence state retained removed keys or lost its empty-set proof", headers, keys, err)
		}
	}
	check(0, 0)
	// Presence with no identity still needs a ready empty key set. Otherwise
	// every global account read would probe the source again for that fragment.
	if _, err := p.admin.Exec(ctx, `UPDATE shadow_events SET detector='presence',user_key='' WHERE organization_id=$1 AND id='d6000000-0000-4000-8000-000000000001'`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || pass.Published != 1 {
		t.Fatal(pass, err)
	}
	check(2, 0)
	if _, err := p.admin.Exec(ctx, `UPDATE shadow_events SET user_key='synthetic-restored-presence-key' WHERE organization_id=$1 AND id='d6000000-0000-4000-8000-000000000001'`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || pass.Published != 1 {
		t.Fatal(pass, err)
	}
	check(2, 2)
}

func TestReadmodelWorkerPrivateAccountsInitializeWithoutExposingKeys(t *testing.T) {
	p, pool := newPrivateReadmodelAccountsFixture(t)
	ctx := context.Background()
	for _, query := range []string{`SELECT user_key FROM public.readmodel_presence_account_hours`, `SELECT user_key FROM public.readmodel_presence_account_days`, `SELECT * FROM public.readmodel_presence_account_buckets`, `SELECT * FROM milvago_storage.readmodel_presence_account_hours_h00`, `DELETE FROM public.readmodel_presence_account_days WHERE false`} {
		if _, err := pool.Exec(ctx, query); err == nil {
			t.Fatal("restricted projector accessed private identity storage", query)
		}
		if _, err := p.a.db.Exec(ctx, query); err == nil {
			t.Fatal("API principal accessed private identity storage", query)
		}
	}
	for _, mutation := range []string{
		`ALTER TABLE public.readmodel_presence_account_hours DROP CONSTRAINT readmodel_presence_account_hours_bucket_fkey`,
		`CREATE POLICY synthetic_open ON milvago_storage.readmodel_presence_account_days_h00 USING(true)`,
		`DROP INDEX public.readmodel_presence_account_hours_expiry; CREATE INDEX readmodel_presence_account_hours_expiry ON public.readmodel_presence_account_hours(organization_id)`,
		`DROP INDEX public.readmodel_presence_account_days_window; CREATE INDEX readmodel_presence_account_days_window ON public.readmodel_presence_account_days(organization_id,bucket_start) INCLUDE(device_id,provider,user_key,last_seen)`,
	} {
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, mutation); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		err = initializeReadmodelAccounts(ctx, tx, p.a.config.RuntimeRole)
		_ = tx.Rollback(ctx)
		if err == nil {
			t.Fatal("private identity model accepted unsafe storage or privileges", mutation)
		}
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `GRANT SELECT(user_key) ON public.readmodel_presence_account_hours TO `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = initializeReadmodelAccounts(ctx, tx, p.a.config.RuntimeRole); err != nil {
		t.Fatal("private account initialization did not revoke a direct column grant", err)
	}
	var readable bool
	if err = tx.QueryRow(ctx, `SELECT has_column_privilege($1,'public.readmodel_presence_account_hours','user_key','SELECT')`, p.a.config.RuntimeRole).Scan(&readable); err != nil || readable {
		t.Fatal("private account key remained readable after initialization", readable, err)
	}
}

func TestReadmodelWorkerPrivateAccountsPublishExactKeysWithoutReadAuthority(t *testing.T) {
	p, pool := newPrivateReadmodelAccountsFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -2)
	prepareFixtureFactDay(t, p.admin, day)
	host := "synthetic-account-presence.example.invalid"
	for n, at := range []time.Time{day.Add(time.Hour), day.Add(65 * time.Minute), day.Add(2 * time.Hour)} {
		seedPresenceReadmodel(t, p, at, n+1, host, "observed", "presence")
	}
	var otherDevice string
	if err := p.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'','synthetic','1','approved') RETURNING id`, p.org, hash(randomToken())).Scan(&otherDevice); err != nil {
		t.Fatal(err)
	}
	other := *p
	other.device = otherDevice
	seedPresenceReadmodel(t, &other, day.Add(time.Hour), 4, host, "observed", "presence")
	if _, err := p.admin.Exec(ctx, `UPDATE shadow_events SET user_key=CASE WHEN id='d6000000-0000-4000-8000-000000000002' THEN 'synthetic-other-key' ELSE 'synthetic-shared-key' END WHERE organization_id=$1 AND provider=$2`, p.org, host); err != nil {
		t.Fatal(err)
	}
	if _, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT public.rebuild_presence_account_hours($1,$2,$3,90)`, p.org, []string{p.device, p.device, otherDevice}, []time.Time{day.Add(time.Hour), day.Add(2 * time.Hour), day.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT public.rebuild_presence_account_days($1,$2,$3,90)`, p.org, []string{p.device, otherDevice}, day); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var hours, days int
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM readmodel_presence_account_hours),(SELECT count(*) FROM readmodel_presence_account_days)`).Scan(&hours, &days); err != nil || hours != 4 || days != 3 {
		t.Fatal("private account rollup lost exact key identity", hours, days, err)
	}
	if result, err := presenceBackfillBatch(ctx, pool, p.org, day, 500); err != nil || !result.Completed {
		t.Fatal(result, err)
	}
	if _, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil {
		t.Fatal(err)
	}
	read, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback(ctx)
	if err = setIdentityRetentionContext(ctx, read, 90, time.Now()); err != nil {
		t.Fatal(err)
	}
	var before, after int64
	if err = read.QueryRow(ctx, `SELECT coalesce(sum(seq_scan+idx_scan),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'shadow_events%'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	var accounts, visits, devices int
	if err = read.QueryRow(ctx, `SELECT accounts,visits,devices FROM public.read_presence_platforms($1,$2,$3,90,1,$4) WHERE provider=$5`, p.org, day, day.AddDate(0, 0, 1), []string{}, host).Scan(&accounts, &visits, &devices); err != nil || accounts != 2 || visits != 4 || devices != 2 {
		t.Fatal("public account count differs from exact private keys", accounts, visits, devices, err)
	}
	if err = read.QueryRow(ctx, `SELECT coalesce(sum(seq_scan+idx_scan),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'shadow_events%'`).Scan(&after); err != nil || after != before {
		t.Fatal("fully cached account aggregate still scanned source facts", before, after, err)
	}
	_ = read.Rollback(ctx)
	read, err = tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if err = read.QueryRow(ctx, `SELECT accounts FROM public.read_presence_platforms($1,$2,$3,90,1,$4) WHERE provider=$5`, p.org, day, day.AddDate(0, 0, 1), []string{}, host).Scan(&accounts); err != nil || accounts != 0 {
		t.Fatal("missing identity context did not withhold every account", accounts, err)
	}
	_ = read.Rollback(ctx)
	refresh, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	var due int
	if err = refresh.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_account_refresh_keys($1,7,500)`, p.org).Scan(&due); err != nil || due != 3 {
		t.Fatal("shorter identity policy did not invalidate all private hour headers", due, err)
	}
	_ = refresh.Rollback(ctx)
	if _, err = p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_account_publish_failure() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN RAISE EXCEPTION 'synthetic private key %',NEW.user_key; END $f$;
 CREATE TRIGGER synthetic_account_publish_failure BEFORE INSERT ON public.readmodel_presence_account_hours FOR EACH ROW EXECUTE FUNCTION public.synthetic_account_publish_failure()`); err != nil {
		t.Fatal(err)
	}
	tx, err = tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `SELECT public.rebuild_presence_account_hours($1,$2,$3,90)`, p.org, []string{p.device}, []time.Time{day.Add(time.Hour)})
	_ = tx.Rollback(ctx)
	var databaseError *pgconn.PgError
	if !errors.As(err, &databaseError) || strings.Contains(databaseError.Message+databaseError.Detail+databaseError.Where, "synthetic-shared-key") || strings.Contains(databaseError.Message+databaseError.Detail+databaseError.Where, "synthetic-other-key") {
		t.Fatal("private publisher exposed a key-bearing internal error")
	}
	if _, err = p.admin.Exec(ctx, `DROP TRIGGER synthetic_account_publish_failure ON public.readmodel_presence_account_hours; DROP FUNCTION public.synthetic_account_publish_failure()`); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`SELECT public.rebuild_presence_account_hours($1,ARRAY[$2::uuid,$2::uuid],ARRAY[$3::timestamptz,$3::timestamptz],90)`,
		`SELECT public.rebuild_presence_account_hours($1,ARRAY[$2::uuid],ARRAY[$3::timestamptz],6)`,
		`SELECT public.rebuild_presence_account_hours($1,array_fill($2::uuid,ARRAY[65]),array_fill($3::timestamptz,ARRAY[65]),90)`,
		`SELECT public.rebuild_presence_account_hours($1,ARRAY[[$2::uuid]],ARRAY[[$3::timestamptz]],90)`,
		`SELECT public.rebuild_presence_account_hours($1,ARRAY[$2::uuid,$2::uuid],ARRAY[$3::timestamptz,$3::timestamptz+interval '24 hours'],90)`,
		`SELECT public.rebuild_presence_account_days($1,ARRAY[$2::uuid],$3::timestamptz+interval '1 minute',90)`,
	} {
		tx, err = tenantTx(ctx, pool, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, query, p.org, p.device, day.Add(time.Hour))
		_ = tx.Rollback(ctx)
		if err == nil {
			t.Fatal("private account publisher accepted malformed scope")
		}
	}
}
