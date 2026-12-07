package app

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type presenceDayBatchCounts struct{ batches, commands, policies, historyUpdates atomic.Int32 }

func (c *presenceDayBatchCounts) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "SELECT configuration,revision FROM public.readmodel_privacy_level(") {
		c.policies.Add(1)
	}
	if strings.HasPrefix(data.SQL, "SELECT public.bump_presence_history(") {
		c.historyUpdates.Add(1)
	}
	return ctx
}
func (*presenceDayBatchCounts) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func (c *presenceDayBatchCounts) TraceBatchStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceBatchStartData) context.Context {
	if data.Batch.Len() > 0 && strings.HasPrefix(data.Batch.QueuedQueries[0].SQL, "INSERT INTO public.readmodel_presence_day_buckets(") {
		c.batches.Add(1)
		c.commands.Add(int32(data.Batch.Len()))
	}
	return ctx
}
func (*presenceDayBatchCounts) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {}
func (*presenceDayBatchCounts) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData)     {}

func TestPresenceReadmodelDaysBatchPinsPolicyAndRollsBackLateFailure(t *testing.T) {
	p, pool := newRestrictedProjectorFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	prepareFixtureFactDay(t, p.admin, day)
	host := "synthetic-day-batch.example.invalid"
	for n := 1; n <= 3; n++ {
		action := "observed"
		if n == 2 {
			action = "blocked"
		}
		seedPresenceReadmodel(t, p, day.Add(time.Duration(n)*time.Hour), n, host, action, "presence")
	}
	// The shared privacy fixture also has an unrelated prompt; keep its source
	// and dirty state outside this three-hour aggregate experiment.
	if _, err := p.admin.Exec(ctx, `UPDATE shadow_events SET user_key=repeat('a',64) WHERE organization_id=$1 AND device_id=$2 AND provider=$3`, p.org, p.device, host); err != nil {
		t.Fatal(err)
	}
	counts := &presenceDayBatchCounts{}
	config := pool.Config().Copy()
	config.ConnConfig.Tracer = counts
	traced, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer traced.Close()
	if pass, err := processReadmodelBatch(ctx, traced, p.org, 64, rebuildShadowBuckets); err != nil || pass.Published != 3 {
		t.Fatal("batched day did not acknowledge its three source hours", pass, err)
	}
	if counts.batches.Load() != 1 || counts.commands.Load() != 4 || counts.policies.Load() != 1 || counts.historyUpdates.Load() != 1 {
		t.Fatal("unexpected day publication counts for batches, commands, policy reads and history updates", counts.batches.Load(), counts.commands.Load(), counts.policies.Load(), counts.historyUpdates.Load())
	}
	check := func(visits, pending int) {
		t.Helper()
		var actual, blocked, accounts, dirty, facts int
		if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT coalesce(sum(visits),0)::integer FROM readmodel_presence_days WHERE organization_id=$1 AND device_id=$2 AND provider=$3),
 (SELECT coalesce(sum(blocked),0)::integer FROM readmodel_presence_days WHERE organization_id=$1 AND device_id=$2 AND provider=$3),
 (SELECT count(*) FROM readmodel_presence_account_days WHERE organization_id=$1 AND device_id=$2 AND provider=$3),
 (SELECT count(*) FROM readmodel_work WHERE organization_id=$1 AND device_id=$2 AND family='shadow' AND bucket_start>=$4 AND bucket_start<$4::timestamptz+interval '24 hours'),
 (SELECT count(*) FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND provider=$3)`, p.org, p.device, host, day).Scan(&actual, &blocked, &accounts, &dirty, &facts); err != nil || actual != visits || blocked != 1 || accounts != 1 || dirty != pending || facts != visits+pending {
			t.Fatal("day batch lost source, exact aggregates or retry markers", actual, blocked, accounts, dirty, facts, err)
		}
	}
	check(3, 0)
	if _, err = p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_day_batch_failure() RETURNS trigger LANGUAGE plpgsql AS $failure$
 BEGIN RAISE EXCEPTION 'synthetic late daily batch failure'; END $failure$;
 REVOKE ALL ON FUNCTION public.synthetic_day_batch_failure() FROM PUBLIC;
 CREATE TRIGGER synthetic_day_batch_failure BEFORE INSERT ON public.readmodel_presence_account_days
 FOR EACH ROW EXECUTE FUNCTION public.synthetic_day_batch_failure()`); err != nil {
		t.Fatal(err)
	}
	seedPresenceReadmodel(t, p, day.Add(4*time.Hour), 4, host, "observed", "presence")
	if pass, err := processReadmodelBatch(ctx, traced, p.org, 64, rebuildShadowBuckets); err == nil || pass.Deferred != 1 || pass.Published != 0 {
		t.Fatal("late command failure did not roll back its entire day batch", pass, err)
	}
	check(3, 1)
	if updates := counts.historyUpdates.Load(); updates != 1 {
		t.Fatal("failed day publication attempted to update history", updates)
	}
	if _, err = p.admin.Exec(ctx, `DROP TRIGGER synthetic_day_batch_failure ON public.readmodel_presence_account_days`); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.readmodel_work SET available_at=clock_timestamp() WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := processReadmodelBatch(ctx, traced, p.org, 64, rebuildShadowBuckets); err != nil || pass.Published != 1 {
		t.Fatal("deferred day batch could not publish after repair", pass, err)
	}
	check(4, 0)
	if updates := counts.historyUpdates.Load(); updates != 2 {
		t.Fatal("retried day publication did not update history once", updates)
	}
}
