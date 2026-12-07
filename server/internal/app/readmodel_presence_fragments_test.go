package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestPresenceReadmodelFragmentsCleanDayAvoidsPlanningLockedHybridRelations(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	prepareFixtureFactDay(t, p.admin, day)
	seedPresenceReadmodel(t, p, day.Add(time.Hour), 1, "one.example.invalid", "observed", "presence")
	seedPresenceReadmodel(t, p, day.Add(2*time.Hour), 2, "two.example.invalid", "blocked", "presence")
	if pass, err := presenceBackfillBatch(ctx, pool, p.org, day, 500); err != nil || !pass.Completed {
		t.Fatal("clean-day coverage failed", pass, err)
	}
	if _, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil {
		t.Fatal(err)
	}
	holder, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(context.Background())
	locked, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer locked.Rollback(ctx)
	if _, err = locked.Exec(ctx, `LOCK TABLE public.readmodel_presence_hours IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	read, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback(ctx)
	if _, err = read.Exec(ctx, `SET LOCAL lock_timeout='100ms'; SET LOCAL statement_timeout='2s'`); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"", "one.example.invalid", "missing.example.invalid"} {
		var visits, blocked, rows int
		err = read.QueryRow(ctx, `SELECT coalesce(sum(visits),0)::integer,coalesce(sum(blocked),0)::integer,count(*)::integer
 FROM public.read_presence_fragments($1,$2,$3,$4) WHERE grain='day'`, p.org, host, day, day.AddDate(0, 0, 1)).Scan(&visits, &blocked, &rows)
		wantVisits, wantBlocked := 2, 1
		if host == "one.example.invalid" {
			wantVisits, wantBlocked = 1, 0
		} else if host != "" {
			wantVisits, wantBlocked = 0, 0
		}
		if err != nil || visits != wantVisits || blocked != wantBlocked || rows != wantVisits {
			t.Fatal("certified clean day planned hybrid storage or changed exact providers", visits, blocked, rows, err)
		}
	}
	for _, test := range []struct {
		name, mutation string
		partial        bool
	}{
		{name: "partial UTC day", partial: true},
		{name: "pending source work", mutation: `INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start)
 SELECT organization_id,device_id,true,'shadow',bucket_start FROM public.readmodel_presence_day_buckets WHERE organization_id=$1 AND bucket_start=$2 LIMIT 1`},
		{name: "expired day", mutation: `UPDATE public.readmodel_presence_day_buckets SET valid_until='-infinity' WHERE organization_id=$1 AND bucket_start=$2`},
		{name: "different retention", mutation: `UPDATE public.readmodel_presence_day_buckets SET retention_days=1 WHERE organization_id=$1 AND bucket_start=$2`},
		{name: "missing coverage", mutation: `DELETE FROM public.readmodel_backfills WHERE organization_id=$1 AND day=($2::timestamptz AT TIME ZONE 'UTC')::date`},
		{name: "outside first fact", mutation: `UPDATE public.readmodel_presence_days SET first_seen=$2::timestamptz-interval '1 minute' WHERE organization_id=$1 AND bucket_start=$2`},
	} {
		if _, err = read.Exec(ctx, `SAVEPOINT synthetic_clean_day_guard`); err != nil {
			t.Fatal(err)
		}
		if test.mutation != "" {
			if _, err = read.Exec(ctx, test.mutation, p.org, day); err != nil {
				t.Fatal(test.name, err)
			}
		}
		lower := day
		if test.partial {
			lower = lower.Add(30 * time.Minute)
		}
		var visits int
		err = read.QueryRow(ctx, `SELECT coalesce(sum(visits),0)::integer FROM public.read_presence_fragments($1,'',$2,$3)`, p.org, lower, day.AddDate(0, 0, 1)).Scan(&visits)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "55P03" {
			t.Errorf("%s incorrectly bypassed the hybrid path: visits=%d error=%v", test.name, visits, err)
		}
		if _, err = read.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_clean_day_guard`); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPresenceReadmodelFragmentsEmptyDayAvoidsPlanningLockedHybridRelations(t *testing.T) {
	p, _ := newPresenceReadmodelFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	prepareFixtureFactDay(t, p.admin, day)
	holder, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(context.Background())
	locked, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer locked.Rollback(ctx)
	if _, err = locked.Exec(ctx, `LOCK TABLE public.readmodel_presence_hours IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	read, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback(ctx)
	if _, err = read.Exec(ctx, `SET LOCAL lock_timeout='100ms'; SET LOCAL statement_timeout='2s'`); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err = read.QueryRow(ctx, `SELECT count(*) FROM public.read_presence_fragments($1,'',$2,$3)`, p.org, day, day.AddDate(0, 0, 1)).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("empty day planned a locked hybrid relation", rows, err)
	}
	_ = read.Rollback(ctx)
	_ = locked.Rollback(ctx)
	seedPresenceReadmodel(t, p, day.Add(time.Hour), 1, "synthetic-late-empty-day.example.invalid", "observed", "presence")
	if err = p.admin.QueryRow(ctx, `SELECT sum(visits)::integer FROM public.read_presence_fragments($1,'',$2,$3)`, p.org, day, day.AddDate(0, 0, 1)).Scan(&rows); err != nil || rows != 1 {
		t.Fatal("a late fact without a day header was skipped", rows, err)
	}
}

func TestPresenceReadmodelFragmentsKeepAllProvidersExactAcrossPartialDays(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -2)
	prepareFixtureFactDay(t, p.admin, day)
	for n, item := range []struct {
		minutes      int
		host, action string
	}{
		{60, "one.example.invalid", "observed"}, {80, "one.example.invalid", "blocked"},
		{100, "two.example.invalid", "blocked"}, {120, "two.example.invalid", "observed"},
		{130, "three.example.invalid", "observed"}, {180, "three.example.invalid", "observed"},
	} {
		seedPresenceReadmodel(t, p, day.Add(time.Duration(item.minutes)*time.Minute), n+1, item.host, item.action, "presence")
	}
	check := func(from, to time.Time) {
		t.Helper()
		tx, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		var difference bool
		err = tx.QueryRow(ctx, `WITH projected AS (
 SELECT provider,device_id,sum(visits)::bigint visits,sum(blocked)::bigint blocked,min(first_seen) first_seen,max(last_seen) last_seen
 FROM public.read_presence_fragments($1,'',$2,$3) GROUP BY provider,device_id), canonical AS (
 SELECT provider,device_id,count(*)::bigint visits,count(*) FILTER(WHERE action='blocked')::bigint blocked,min(occurred_at) first_seen,max(occurred_at) last_seen
 FROM public.shadow_events WHERE organization_id=$1 AND detector='presence' AND occurred_at>=$2 AND occurred_at<$3 GROUP BY provider,device_id)
 SELECT EXISTS((SELECT * FROM projected EXCEPT SELECT * FROM canonical) UNION ALL (SELECT * FROM canonical EXCEPT SELECT * FROM projected))`, p.org, from, to).Scan(&difference)
		if err != nil || difference {
			t.Fatal("multi-provider fragments changed exact source aggregates", difference, err)
		}
	}
	check(day, day.AddDate(0, 0, 1))
	if result, err := presenceBackfillBatch(ctx, pool, p.org, day, 500); err != nil || !result.Completed {
		t.Fatal(result, err)
	}
	if _, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil {
		t.Fatal(err)
	}
	check(day, day.AddDate(0, 0, 1))
	for _, bounds := range [][2]int{{70, 150}, {90, 140}, {110, 170}, {60, 120}} {
		check(day.Add(time.Duration(bounds[0])*time.Minute), day.Add(time.Duration(bounds[1])*time.Minute))
	}
	seedPresenceReadmodel(t, p, day.Add(110*time.Minute), 7, "four.example.invalid", "blocked", "presence")
	check(day.Add(70*time.Minute), day.Add(150*time.Minute))
	if _, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil {
		t.Fatal(err)
	}
	check(day.Add(70*time.Minute), day.Add(150*time.Minute))
	api, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer api.Rollback(ctx)
	if _, err = api.Exec(ctx, `SELECT * FROM public.read_presence_fragments($1,'',$2,$3)`, p.org, day, day.AddDate(0, 0, 1)); err == nil {
		t.Fatal("API login executed private model fragments directly")
	}
}
