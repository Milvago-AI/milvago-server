package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Called only by the explicit full-horizon profile, after all daily families
// have their 1,103 partitions. This is metadata/planning qualification, not a
// physical three-year fleet dataset.
func qualifyReadmodelHorizon(t *testing.T, p *projectionFixture) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	started := time.Now()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		t.Fatal(err)
	}
	role := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	if err = initializeReadmodelOutbox(ctx, tx, role); err != nil {
		t.Fatal("full-horizon bounded outbox installation failed", err)
	}
	if err = initializeReadmodelPresence(ctx, tx, role); err != nil {
		t.Fatal("full-horizon bounded model installation failed", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("installed outbox and presence models across the complete source horizon in %s", time.Since(started))
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	seedPresenceReadmodel(t, p, at, 1, "one.example.invalid", "observed", "presence")
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		tx, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		if err = boundStorageTransaction(ctx, tx); err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
		var count, tables, indexes int
		point := time.Now()
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.shadow_events
 WHERE organization_id=$1 AND device_id=$2 AND occurred_at>=$3 AND occurred_at<$4 AND detector='presence'`, p.org, p.device, at, at.Add(time.Hour)).Scan(&count); err != nil {
			tx.Rollback(ctx)
			t.Fatal("full-horizon point query failed", mode, err)
		}
		elapsed := time.Since(point)
		if err = tx.QueryRow(ctx, `SELECT count(*) FILTER(WHERE c.relkind IN ('r','p')),count(*) FILTER(WHERE c.relkind IN ('i','I'))
 FROM pg_locks l JOIN pg_class c ON c.oid=l.relation JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE l.pid=pg_backend_pid() AND l.mode='AccessShareLock' AND n.nspname IN ('public','milvago_storage') AND c.relname LIKE 'shadow_events%'`).Scan(&tables, &indexes); err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
		tx.Rollback(ctx)
		t.Logf("full_horizon_point mode=%s events=%d elapsed=%s table_locks=%d index_locks=%d", mode, count, elapsed, tables, indexes)
		if count != 1 || (mode == "force_custom_plan" && (tables > 4 || indexes > 128)) {
			t.Error("custom point query did not keep its source relation locks bounded")
		}
	}
	for pass := range 8 {
		if pass > 0 {
			if _, err = p.admin.Exec(ctx, `UPDATE shadow_events SET model='Synthetic invalidation' WHERE organization_id=$1 AND device_id=$2 AND id='d6000000-0000-4000-8000-000000000001'`, p.org, p.device); err != nil {
				t.Fatal(err)
			}
		}
		var sourceLocks int
		var sourceNames []string
		point := time.Now()
		result, err := processReadmodelBatch(ctx, p.admin, p.org, 32, func(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
			if err := rebuildPresenceBuckets(ctx, tx, buckets); err != nil {
				return err
			}
			return tx.QueryRow(ctx, `SELECT count(*),array_agg(c.relname::text ORDER BY c.relname) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE l.pid=pg_backend_pid() AND l.mode='AccessShareLock' AND c.relkind IN ('r','p')
 AND n.nspname IN ('public','milvago_storage') AND c.relname LIKE 'shadow_events%'`).Scan(&sourceLocks, &sourceNames)
		})
		if err != nil || result.Published != 1 || sourceLocks > 4 {
			t.Fatal("full-horizon reconstruction did not bound source locks", result, sourceLocks, sourceNames, err)
		}
		t.Logf("full_horizon_projection pass=%d elapsed=%s source_table_locks=%d", pass, time.Since(point), sourceLocks)
	}
	var visits int
	if err = p.admin.QueryRow(ctx, `SELECT sum(visits) FROM readmodel_presence_hours`).Scan(&visits); err != nil || visits != 1 {
		t.Fatal("full-horizon reconstruction lost source", visits, err)
	}
	read, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	upper := time.Now().UTC()
	for pass := range 8 {
		point := time.Now()
		if err = read.QueryRow(ctx, `SELECT sum(visits) FROM public.read_presence_devices($1,$2,$3,$4)`, p.org, "one.example.invalid", upper.Add(-31*24*time.Hour), upper).Scan(&visits); err != nil || visits != 1 {
			_ = read.Rollback(ctx)
			t.Fatal("full-horizon interactive reader lost source", visits, err)
		}
		var sourceLocks int
		if err = read.QueryRow(ctx, `SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE l.pid=pg_backend_pid() AND l.mode='AccessShareLock' AND c.relkind IN ('r','p')
 AND n.nspname IN ('public','milvago_storage') AND c.relname LIKE 'shadow_events%'`).Scan(&sourceLocks); err != nil || sourceLocks > 34 {
			_ = read.Rollback(ctx)
			t.Fatal("31-day read planned the full physical retention horizon", sourceLocks, err)
		}
		t.Logf("full_horizon_interactive pass=%d elapsed=%s source_table_locks=%d", pass, time.Since(point), sourceLocks)
	}
	_ = read.Rollback(ctx)
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, 8)
	if err = prepareFactStorageDay(ctx, p.admin, "shadow_events", day); err != nil {
		t.Fatal("new source partition could not be prepared after outbox installation", err)
	}
	var inherited bool
	if err = p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=to_regclass($1) AND t.tgparentid<>0
 AND t.tgfoid='public.queue_readmodel_change()'::regprocedure AND NOT t.tgisinternal)`, "milvago_storage.shadow_events_d"+day.Format("20060102")).Scan(&inherited); err != nil || !inherited {
		t.Fatal("new daily partition did not inherit its durable producer", inherited, err)
	}
}
