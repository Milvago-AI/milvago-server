package app

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newReadmodelWorkerFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p := newProjectionFixture(t)
	installReadmodelOutboxFixture(t, p)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `CREATE TABLE milvago_storage.synthetic_readmodel_output (
 organization_id uuid NOT NULL,device_id uuid NOT NULL,bucket_start timestamptz NOT NULL,events bigint NOT NULL,
 PRIMARY KEY(organization_id,device_id,bucket_start))`); err != nil {
		t.Fatal(err)
	}
	cfg := p.admin.Config().Copy()
	cfg.MaxConns = 4
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return p, pool
}

func publishSyntheticReadmodel(ctx context.Context, tx pgx.Tx, bucket readmodelBucket) error {
	if bucket.Family != "shadow" || !bucket.DeviceScoped {
		return errors.New("unexpected synthetic source")
	}
	_, err := tx.Exec(ctx, `INSERT INTO milvago_storage.synthetic_readmodel_output
 SELECT $1,$2,$3,count(*) FROM public.shadow_events
 WHERE organization_id=$1 AND device_id=$2 AND occurred_at>=$3 AND occurred_at<$4
 AND provider='synthetic-outbox.example.invalid'
 ON CONFLICT(organization_id,device_id,bucket_start) DO UPDATE SET events=excluded.events`,
		bucket.OrganizationID, bucket.DeviceID, bucket.Start, bucket.Start.Add(time.Hour))
	return err
}

func seedReadmodelWorker(t *testing.T, p *projectionFixture, at time.Time, n int) {
	t.Helper()
	if _, err := p.admin.Exec(context.Background(), syntheticOutboxEventSQL, p.org, p.device,
		fmt.Sprintf("d5000000-0000-4000-8000-%012d", n), at); err != nil {
		t.Fatal(err)
	}
}

func TestReadmodelWorkerAtomicPublicationAndIsolation(t *testing.T) {
	p, pool := newReadmodelWorkerFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedReadmodelWorker(t, p, at, 1)
	seedReadmodelWorker(t, p, at.Add(time.Minute), 2)
	if result, err := processReadmodelBucket(ctx, pool, "00000000-0000-4000-8000-000000000099", publishSyntheticReadmodel); err != nil || result.Claimed {
		t.Fatal("worker claimed another organization's source", result, err)
	}
	if result, err := processReadmodelBucket(ctx, p.a.db, p.org, publishSyntheticReadmodel); err == nil || result.Claimed {
		t.Fatal("API runtime manipulated the private work queue", result, err)
	}
	if result, err := processReadmodelBucket(ctx, pool, p.org, publishSyntheticReadmodel); err != nil || !result.Claimed || !result.Published || result.Deferred {
		t.Fatal("committed facts were not published", result, err)
	}
	var output, dirty int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT events FROM milvago_storage.synthetic_readmodel_output),(SELECT count(*) FROM readmodel_work)`).Scan(&output, &dirty); err != nil || output != 2 || dirty != 0 {
		t.Fatal("publication and acknowledgement did not commit together", output, dirty, err)
	}
	if result, err := processReadmodelBucket(ctx, pool, p.org, publishSyntheticReadmodel); err != nil || result.Claimed {
		t.Fatal("idle worker invented work", result, err)
	}
	for _, org := range []string{"", "not-a-uuid", "' OR true --"} {
		if _, err := processReadmodelBucket(ctx, nil, org, publishSyntheticReadmodel); err == nil {
			t.Fatal("invalid organization accepted")
		}
	}
	if _, err := processReadmodelBucket(ctx, nil, p.org, nil); err == nil {
		t.Fatal("missing publisher accepted")
	}
}

func TestReadmodelWorkerFailureRollsBackAndDoesNotStarve(t *testing.T) {
	for _, sqlFailure := range []bool{false, true} {
		t.Run(fmt.Sprintf("sql_error_%t", sqlFailure), func(t *testing.T) {
			p, pool := newReadmodelWorkerFixture(t)
			ctx := context.Background()
			at := time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour)
			seedReadmodelWorker(t, p, at, 1)
			seedReadmodelWorker(t, p, at.Add(time.Hour), 2)
			fail := func(ctx context.Context, tx pgx.Tx, b readmodelBucket) error {
				if err := publishSyntheticReadmodel(ctx, tx, b); err != nil {
					return err
				}
				if sqlFailure {
					_, err := tx.Exec(ctx, `SELECT 1/0`)
					return err
				}
				return errors.New("synthetic publication failure")
			}
			result, err := processReadmodelBucket(ctx, pool, p.org, fail)
			if err == nil || !result.Claimed || result.Published || !result.Deferred {
				t.Fatal("failed publication was acknowledged or lost", result, err)
			}
			var outputs, pending, attempts int
			var delay float64
			if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM milvago_storage.synthetic_readmodel_output),
 (SELECT count(*) FROM readmodel_work),attempts,extract(epoch FROM available_at-clock_timestamp())
 FROM readmodel_work WHERE bucket_start=$1`, at).Scan(&outputs, &pending, &attempts, &delay); err != nil || outputs != 0 || pending != 2 || attempts != 1 || delay <= 0 || delay > 1 {
				t.Fatal("failed work lost its rollback or bounded retry", outputs, pending, attempts, delay, err)
			}
			if result, err = processReadmodelBucket(ctx, pool, p.org, publishSyntheticReadmodel); err != nil || !result.Published {
				t.Fatal("failing bucket starved unrelated due work", result, err)
			}
			// Advance only fixture retry eligibility: no sleep or production clock change.
			if _, err = p.admin.Exec(ctx, `UPDATE readmodel_work SET available_at=clock_timestamp(),attempts=16`); err != nil {
				t.Fatal(err)
			}
			if result, err = processReadmodelBucket(ctx, pool, p.org, fail); err == nil || !result.Deferred {
				t.Fatal("repeated failure was lost", result, err)
			}
			if err = p.admin.QueryRow(ctx, `SELECT attempts,extract(epoch FROM available_at-clock_timestamp()) FROM readmodel_work`).Scan(&attempts, &delay); err != nil || attempts != 16 || delay <= 59 || delay > 60 {
				t.Fatal("retry counter or delay grew without bound", attempts, delay, err)
			}
			if _, err = p.admin.Exec(ctx, `UPDATE readmodel_work SET available_at=clock_timestamp()`); err != nil {
				t.Fatal(err)
			}
			if result, err = processReadmodelBucket(ctx, pool, p.org, publishSyntheticReadmodel); err != nil || !result.Published {
				t.Fatal("failed bucket could not recover", result, err)
			}
			var total int
			if err = p.admin.QueryRow(ctx, `SELECT sum(events) FROM milvago_storage.synthetic_readmodel_output`).Scan(&total); err != nil || total != 2 {
				t.Fatal("recovery duplicated or omitted committed source", total, err)
			}
		})
	}
}

func TestReadmodelWorkerSkipLockedCancellationAndPrivacyOrder(t *testing.T) {
	p, pool := newReadmodelWorkerFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedReadmodelWorker(t, p, at, 1)
	seedReadmodelWorker(t, p, at.Add(time.Hour), 2)
	locked, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer locked.Rollback(ctx)
	if _, err = locked.Exec(ctx, `SELECT 1 FROM readmodel_work WHERE bucket_start=$1 FOR UPDATE`, at); err != nil {
		t.Fatal(err)
	}
	if result, err := processReadmodelBucket(ctx, pool, p.org, publishSyntheticReadmodel); err != nil || !result.Published {
		t.Fatal("worker waited for another worker's marker", result, err)
	}
	if err = locked.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	cancelled, stop := context.WithCancel(ctx)
	stop()
	if result, err := processReadmodelBucket(cancelled, pool, p.org, publishSyntheticReadmodel); err == nil || result.Published {
		t.Fatal("cancelled work was acknowledged", result, err)
	}
	barrier, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer barrier.Rollback(ctx)
	if _, err = barrier.Exec(ctx, `SELECT pg_advisory_xact_lock(`+barrierKeySQL+`)`, p.org); err != nil {
		t.Fatal(err)
	}
	if result, err := processReadmodelBucket(ctx, pool, p.org, publishSyntheticReadmodel); err == nil || result.Claimed {
		t.Fatal("worker claimed source while privacy mutation held its barrier", result, err)
	}
	if err = barrier.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	deadline, finish := context.WithTimeout(ctx, 100*time.Millisecond)
	defer finish()
	if result, err := processReadmodelBucket(deadline, pool, p.org, func(ctx context.Context, tx pgx.Tx, _ readmodelBucket) error {
		_, err := tx.Exec(ctx, `SELECT pg_sleep(10)`)
		return err
	}); err == nil || !result.Claimed || result.Published {
		t.Fatal("cancelled publication was acknowledged", result, err)
	}
	if result, err := processReadmodelBucket(ctx, pool, p.org, publishSyntheticReadmodel); err != nil || !result.Published {
		t.Fatal("cancelled publication did not release durable work", result, err)
	}
}

func TestReadmodelWorkerConcurrentProducerRemainsDirty(t *testing.T) {
	p, pool := newReadmodelWorkerFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	seedReadmodelWorker(t, p, at, 1)
	claimed := make(chan uint32, 1)
	release := make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		_, err := processReadmodelBucket(ctx, pool, p.org, func(ctx context.Context, tx pgx.Tx, bucket readmodelBucket) error {
			if err := publishSyntheticReadmodel(ctx, tx, bucket); err != nil {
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
		finished <- err
	}()
	var pid uint32
	select {
	case pid = <-claimed:
	case err := <-finished:
		t.Fatal("worker did not reach publication", err)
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
		_, err = tx.Exec(ctx, syntheticOutboxEventSQL, p.org, p.device, "d5000000-0000-4000-8000-000000000002", at)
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
			t.Fatal("producer bypassed publication's marker lock", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	close(release)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if err := <-produced; err != nil {
		t.Fatal(err)
	}
	var events, dirty int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT events FROM milvago_storage.synthetic_readmodel_output),(SELECT count(*) FROM readmodel_work)`).Scan(&events, &dirty); err != nil || events != 1 || dirty != 1 {
		t.Fatal("concurrent source commit was acknowledged without publication", events, dirty, err)
	}
	if result, err := processReadmodelBucket(ctx, pool, p.org, publishSyntheticReadmodel); err != nil || !result.Published {
		t.Fatal("concurrent source could not be reconstructed", result, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT events FROM milvago_storage.synthetic_readmodel_output),(SELECT count(*) FROM readmodel_work)`).Scan(&events, &dirty); err != nil || events != 2 || dirty != 0 {
		t.Fatal("concurrent source was duplicated or lost", events, dirty, err)
	}
}

func TestReadmodelWorkerPolicyLockPrecedesEveryFamilyMarker(t *testing.T) {
	p, pool := newReadmodelWorkerFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	seedReadmodelWorker(t, p, at, 1)
	policy, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer policy.Rollback(ctx)
	if _, err = policy.Exec(ctx, `SELECT 1 FROM settings WHERE organization_id=$1 FOR UPDATE`, p.org); err != nil {
		t.Fatal(err)
	}
	if result, err := processReadmodelBucket(ctx, pool, p.org, publishSyntheticReadmodel); err == nil || result.Claimed {
		t.Fatal("worker claimed a marker before current settings were stable", result, err)
	}
	if err = policy.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if result, err := processReadmodelBucket(ctx, pool, p.org, publishSyntheticReadmodel); err != nil || !result.Published {
		t.Fatal("policy change prevented subsequent reconstruction", result, err)
	}
}
