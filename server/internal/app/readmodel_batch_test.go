package app

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestReadmodelWorkerBatchCoalescesSmallFreshWorkWithoutDelayingFullOrOldWork(t *testing.T) {
	p, pool := newReadmodelWorkerFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-10 * time.Hour)
	publish := func(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
		for _, bucket := range buckets {
			if err := publishSyntheticReadmodel(ctx, tx, bucket); err != nil {
				return err
			}
		}
		return nil
	}
	seedReadmodelWorker(t, p, at, 1)
	if pass, err := processReadmodelBatch(ctx, pool, p.org, 4, publish); err != nil || pass.Published != 1 {
		t.Fatal("immediate caller lost its publication behavior", pass, err)
	}
	seedReadmodelWorker(t, p, at.Add(time.Hour), 2)
	if pass, err := processReadmodelBatchCoalesced(ctx, pool, p.org, 4, 250, publish); err != nil || pass.Claimed != 0 {
		t.Fatal("small fresh work was not accumulated", pass, err)
	}
	if pool.Stat().AcquiredConns() != 0 {
		t.Fatal("coalescing retained a database connection")
	}
	var pending int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_work WHERE organization_id=$1`, p.org).Scan(&pending); err != nil || pending != 1 {
		t.Fatal("coalescing lost its durable marker", pending, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE readmodel_work SET queued_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := processReadmodelBatchCoalesced(ctx, pool, p.org, 4, 250, publish); err != nil || pass.Published != 1 {
		t.Fatal("old work waited for a full batch", pass, err)
	}
	for n := 3; n <= 6; n++ {
		seedReadmodelWorker(t, p, at.Add(time.Duration(n)*time.Hour), n)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE readmodel_work SET queued_at=clock_timestamp() WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := processReadmodelBatchCoalesced(ctx, pool, p.org, 4, 250, publish); err != nil || pass.Published != 4 {
		t.Fatal("full fresh batch was delayed", pass, err)
	}
	seedReadmodelWorker(t, p, at.Add(7*time.Hour), 7)
	if _, err := p.admin.Exec(ctx, `UPDATE readmodel_work SET queued_at=clock_timestamp()+interval '1 hour' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := processReadmodelBatchCoalesced(ctx, pool, p.org, 4, 250, publish); err != nil || pass.Published != 1 {
		t.Fatal("clock regression froze durable work", pass, err)
	}
	var facts int
	if err := p.admin.QueryRow(ctx, `SELECT coalesce(sum(events),0)::integer FROM milvago_storage.synthetic_readmodel_output WHERE organization_id=$1`, p.org).Scan(&facts); err != nil || facts != 7 {
		t.Fatal("coalescing changed exact source custody", facts, err)
	}
	for _, invalid := range []int{-1, 251} {
		if _, err := processReadmodelBatchCoalesced(ctx, nil, p.org, 4, invalid, publish); err == nil {
			t.Fatal("invalid coalescing window accepted")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := processReadmodelBatchCoalesced(canceled, pool, p.org, 4, 100, publish); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation was lost while coalescing", err)
	}
}

func TestReadmodelWorkerBatchBoundedPublicationMatchesFacts(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-65 * time.Hour)
	for n := range 65 {
		action := "observed"
		if n%3 == 0 {
			action = "blocked"
		}
		seedPresenceReadmodel(t, p, at.Add(time.Duration(n)*time.Hour), n, fmt.Sprintf("service%d.example.invalid", n%2), action, "presence")
	}
	publish := func(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
		if err := rebuildPresenceBuckets(ctx, tx, buckets); err != nil {
			return err
		}
		var mode string
		if err := tx.QueryRow(ctx, `SELECT current_setting('plan_cache_mode')`).Scan(&mode); err != nil {
			return err
		}
		if mode != "force_custom_plan" {
			return fmt.Errorf("presence publication changed its caller's plan mode: %s", mode)
		}
		return nil
	}
	first, err := processReadmodelBatch(ctx, pool, p.org, 64, publish)
	if err != nil || first.Claimed != 64 || first.Published != 64 || first.Deferred != 0 {
		t.Fatal("bounded batch did not publish 64 distinct buckets", first, err)
	}
	second, err := processReadmodelBatch(ctx, pool, p.org, 64, publish)
	if err != nil || second.Claimed != 1 || second.Published != 1 {
		t.Fatal("remaining source was skipped", second, err)
	}
	check := func() {
		t.Helper()
		var same bool
		if err := p.admin.QueryRow(ctx, `WITH expected AS (
 SELECT organization_id,device_id,date_trunc('hour',occurred_at,'UTC') bucket_start,provider,count(*) visits,
 count(*) FILTER(WHERE action='blocked') blocked,min(occurred_at) first_seen,max(occurred_at) last_seen
 FROM shadow_events WHERE organization_id=$1 AND detector='presence' GROUP BY organization_id,device_id,3,provider
 ), actual AS (SELECT * FROM readmodel_presence_hours WHERE organization_id=$1)
 SELECT NOT EXISTS((SELECT * FROM expected EXCEPT SELECT * FROM actual) UNION ALL (SELECT * FROM actual EXCEPT SELECT * FROM expected))`, p.org).Scan(&same); err != nil || !same {
			t.Fatal("batch projection changed exact source counts or timestamps", same, err)
		}
	}
	check()
	if _, err := p.admin.Exec(ctx, `DELETE FROM shadow_events WHERE organization_id=$1 AND id='d6000000-0000-4000-8000-000000000000'`, p.org); err != nil {
		t.Fatal(err)
	}
	if result, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || result.Published != 1 {
		t.Fatal("source deletion was not reconstructed", result, err)
	}
	check()
	for _, limit := range []int{-1, 0, 65} {
		if _, err := processReadmodelBatch(ctx, nil, p.org, limit, rebuildPresenceBuckets); err == nil {
			t.Fatal("invalid publication bound accepted")
		}
	}
}

func TestReadmodelWorkerBatchRollbackRetriesBucketsIndividually(t *testing.T) {
	for _, sqlError := range []bool{false, true} {
		t.Run(fmt.Sprintf("sql_error_%t", sqlError), func(t *testing.T) {
			p, pool := newPresenceReadmodelFixture(t)
			ctx := context.Background()
			at := time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour)
			for n := range 3 {
				seedPresenceReadmodel(t, p, at.Add(time.Duration(n)*time.Hour), n, "one.example.invalid", "observed", "presence")
			}
			bad := at.Add(2 * time.Hour)
			publish := func(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
				if err := rebuildPresenceBuckets(ctx, tx, buckets); err != nil {
					return err
				}
				for _, b := range buckets {
					if b.Start.Equal(bad) {
						if sqlError {
							_, err := tx.Exec(ctx, `SELECT 1/0`)
							return err
						}
						return errors.New("synthetic bad bucket")
					}
				}
				return nil
			}
			result, err := processReadmodelBatch(ctx, pool, p.org, 32, publish)
			if err == nil || result.Published != 0 || result.Deferred != 3 {
				t.Fatal("failed batch was acknowledged", result, err)
			}
			var outputs, pending int
			if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM readmodel_presence_hours),(SELECT count(*) FROM readmodel_work)`).Scan(&outputs, &pending); err != nil || outputs != 0 || pending != 3 {
				t.Fatal("failed batch partially committed model or acknowledgement", outputs, pending, err)
			}
			if _, err = p.admin.Exec(ctx, `UPDATE readmodel_work SET available_at=bucket_start`); err != nil {
				t.Fatal(err)
			}
			for n := range 3 {
				result, err = processReadmodelBatch(ctx, pool, p.org, 32, publish)
				if result.Claimed != 1 || (n < 2 && (err != nil || result.Published != 1)) || (n == 2 && (err == nil || result.Deferred != 1)) {
					t.Fatal("failed batch companions did not retry independently", n, result, err)
				}
			}
			seedPresenceReadmodel(t, p, at.Add(-time.Hour), 4, "one.example.invalid", "observed", "presence")
			if result, err = processReadmodelBatch(ctx, pool, p.org, 32, publish); err != nil || result.Published != 1 {
				t.Fatal("bad bucket starved newly due healthy source", result, err)
			}
			if err = p.admin.QueryRow(ctx, `SELECT (SELECT sum(visits) FROM readmodel_presence_hours),(SELECT count(*) FROM readmodel_work)`).Scan(&outputs, &pending); err != nil || outputs != 3 || pending != 1 {
				t.Fatal("adaptive retry lost healthy source or bad marker", outputs, pending, err)
			}
		})
	}
}

func TestReadmodelWorkerBatchConcurrentIngestionRemainsDirty(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedPresenceReadmodel(t, p, at, 1, "one.example.invalid", "observed", "presence")
	seedPresenceReadmodel(t, p, at.Add(time.Hour), 2, "one.example.invalid", "observed", "presence")
	claimed, release, done := make(chan uint32, 1), make(chan struct{}), make(chan error, 1)
	go func() {
		_, err := processReadmodelBatch(ctx, pool, p.org, 32, func(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
			if err := rebuildPresenceBuckets(ctx, tx, buckets); err != nil {
				return err
			}
			claimed <- tx.Conn().PgConn().PID()
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		done <- err
	}()
	var pid uint32
	select {
	case pid = <-claimed:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	produced := make(chan error, 1)
	go func() {
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			produced <- err
			return
		}
		defer tx.Rollback(ctx)
		_, err = tx.Exec(ctx, `SELECT 1 FROM devices WHERE organization_id=$1 AND id=$2 FOR UPDATE`, p.org, p.device)
		if err == nil {
			_, err = tx.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector)
 VALUES($1,$2,'d6000000-0000-4000-8000-000000000003',$3,'navigation','one.example.invalid','browser','chrome','observed',1,0,'unknown','presence')`, p.org, p.device, at)
		}
		if err == nil {
			err = tx.Commit(ctx)
		}
		produced <- err
	}()
	for {
		var blocked bool
		if err := p.a.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename=current_user AND $1::integer=ANY(pg_blocking_pids(pid)))`, int32(pid)).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case err := <-produced:
			t.Fatal("producer bypassed device-before-marker batch protection", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-produced; err != nil {
		t.Fatal(err)
	}
	var visits, dirty int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT sum(visits) FROM readmodel_presence_hours),(SELECT count(*) FROM readmodel_work)`).Scan(&visits, &dirty); err != nil || visits != 2 || dirty != 1 {
		t.Fatal("publication acknowledged a source that arrived later", visits, dirty, err)
	}
	if result, err := processReadmodelBatch(ctx, pool, p.org, 32, rebuildPresenceBuckets); err != nil || result.Published != 1 {
		t.Fatal(result, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT sum(visits) FROM readmodel_presence_hours`).Scan(&visits); err != nil || visits != 3 {
		t.Fatal("later source was lost", visits, err)
	}
}

func TestReadmodelWorkerBatchCancellationPreservesAllWork(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedPresenceReadmodel(t, p, at, 1, "one.example.invalid", "observed", "presence")
	seedPresenceReadmodel(t, p, at.Add(time.Hour), 2, "one.example.invalid", "observed", "presence")
	deadline, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	result, err := processReadmodelBatch(deadline, pool, p.org, 32, func(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
		if err := rebuildPresenceBuckets(ctx, tx, buckets); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `SELECT pg_sleep(10)`)
		return err
	})
	if err == nil || result.Published != 0 || result.Deferred != 0 {
		t.Fatal("cancelled batch acknowledged work", result, err)
	}
	var outputs, pending int
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM readmodel_presence_hours),(SELECT count(*) FROM readmodel_work)`).Scan(&outputs, &pending); err != nil || outputs != 0 || pending != 2 {
		t.Fatal("cancelled batch lost markers or leaked partial output", outputs, pending, err)
	}
	if result, err = processReadmodelBatch(ctx, pool, p.org, 32, rebuildPresenceBuckets); err != nil || result.Published != 2 {
		t.Fatal("cancelled batch could not resume", result, err)
	}
}

func TestReadmodelWorkerBatchDistinguishesNullAndZeroDevice(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	zero := "00000000-0000-0000-0000-000000000000"
	if _, err := p.admin.Exec(ctx, `INSERT INTO devices(id,organization_id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,$3,'Synthetic zero device','test','0.7.0','approved')`, zero, p.org, hash(randomToken())); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_decisions(organization_id,channel,policy_fingerprint,device_id,action,delivery,decisions,expires_at)
 SELECT $1,'browser',repeat('a',64),device,'observe','prepared','[]',now()+interval '1 day'
 FROM (VALUES(NULL::uuid),('00000000-0000-0000-0000-000000000000'::uuid)) d(device)`, p.org); err != nil {
		t.Fatal(err)
	}
	var scoped, standalone int
	result, err := processReadmodelBatch(ctx, pool, p.org, 32, func(_ context.Context, _ pgx.Tx, buckets []readmodelBucket) error {
		for _, b := range buckets {
			if b.DeviceID != zero || b.Family != "dlp" || b.OrganizationID != p.org {
				return errors.New("wrong batch locator")
			}
			if b.DeviceScoped {
				scoped++
			} else {
				standalone++
			}
		}
		return nil
	})
	if err != nil || result.Published != 2 || scoped != 1 || standalone != 1 {
		t.Fatal("batch collapsed standalone and real zero-device locators", result, scoped, standalone, err)
	}
}
