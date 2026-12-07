package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// This source-scan diagnostic is not an endurance or cold-OS capacity result.
func TestProductionShadowPublisherFreshPartitionProbe(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices
 (organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1::uuid,('d4780000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,
 sha256(convert_to($1::uuid::text||'synthetic-shadow-probe-'||n,'UTF8')),
 'Synthetic publisher probe','test','0.7.0','approved' FROM generate_series(1,8000) n`, p.org); err != nil {
		t.Fatal(err)
	}
	for round := range 2 {
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity)
 SELECT $1::uuid,('d4780000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,gen_random_uuid(),
 $2::timestamptz+($3::integer*8000+n)*interval '1 microsecond','prompt',
 'synthetic-publisher-probe.example.invalid','browser','chrome','observed',1,12,'unknown'
 FROM generate_series(1,8000) n`, p.org, at.Add(time.Minute), round); err != nil {
			t.Fatal(err)
		}
	}
	for _, phase := range []string{"fresh-statistics", "after-analyze"} {
		if phase == "after-analyze" {
			leaf := pgx.Identifier{"milvago_storage", "shadow_events_d" + at.Format("20060102")}.Sanitize()
			if _, err := p.admin.Exec(ctx, `ANALYZE `+leaf); err != nil {
				t.Fatal(err)
			}
		}
		var readRows, controlRows, controlCount int64
		var elapsed time.Duration
		pass, err := processReadmodelBatchQueue(ctx, pool, p.org, 64, 0, false, "shadow", shadowOverviewReadmodelQueue,
			func(work context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
				// Heap counters must also expose covering-index reads in the negative
				// control. This transaction-local diagnostic setting is not shipped.
				if _, err := tx.Exec(work, `SET LOCAL enable_indexonlyscan=off`); err != nil {
					return err
				}
				reads := func() (int64, error) {
					var n int64
					err := tx.QueryRow(work, `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint
 FROM pg_stat_xact_user_tables WHERE relid IN(SELECT relid FROM pg_partition_tree('public.shadow_events'))`).Scan(&n)
					return n, err
				}
				before, err := reads()
				if err != nil {
					return err
				}
				started := time.Now()
				if err = publishShadowOverviewBuckets(work, tx, buckets); err != nil {
					return err
				}
				elapsed = time.Since(started)
				after, err := reads()
				if err != nil {
					return err
				}
				readRows = after - before
				if err = tx.QueryRow(work, `SELECT count(*) FROM public.shadow_events
 WHERE organization_id=$1 AND occurred_at>=$2 AND occurred_at<$3`, p.org, at, at.Add(time.Hour)).Scan(&controlCount); err != nil {
					return err
				}
				control, err := reads()
				controlRows = control - after
				return err
			})
		if err != nil || pass.Claimed != 64 || pass.Published != 64 || pass.Deferred != 0 {
			t.Fatal("bounded publisher probe did not publish its claimed scope", pass, err)
		}
		t.Logf("shadow_publisher_probe phase=%s source_rows_read=%d publisher_ms=%.3f scopes=%d control_count=%d control_rows=%d index_only_disabled_for_oracle=true not_capacity_evidence=true",
			phase, readRows, float64(elapsed)/float64(time.Millisecond), pass.Claimed, controlCount, controlRows)
		if controlCount < 16000 || controlRows < 16000 {
			t.Fatal("publisher scan oracle missed the full-source negative control", controlCount, controlRows)
		}
		if readRows > 4096 {
			t.Errorf("publisher read unrelated source instead of its bounded device/hour scope: phase=%s rows=%d", phase, readRows)
		}
	}
}
