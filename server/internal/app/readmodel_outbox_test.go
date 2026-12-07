package app

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func installReadmodelOutboxFixture(t *testing.T, p *projectionFixture) {
	t.Helper()
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = initializeReadmodelOutbox(ctx, tx, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

const syntheticOutboxEventSQL = `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity)
 VALUES($1,$2,$3,$4,'prompt','synthetic-outbox.example.invalid','browser','chrome','observed',1,1,'unknown')`

func TestReadmodelOutboxAtomicCoalescingAndDeviceRemoval(t *testing.T) {
	p := newProjectionFixture(t)
	// This case owns only its synthetic facts; unrelated fixture sources remain.
	if err := p.admin.QueryRow(context.Background(), `INSERT INTO public.devices(organization_id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,'','test','0.5.0','approved') RETURNING id`, p.org, hash(randomToken())).Scan(&p.device); err != nil {
		t.Fatal(err)
	}

	installReadmodelOutboxFixture(t, p)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	id := "d1000000-0000-4000-8000-000000000001"
	count := func(want int) {
		t.Helper()
		var n int
		if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work WHERE family='shadow'`).Scan(&n); err != nil || n != want {
			t.Fatal("unexpected durable dirty buckets", n, want, err)
		}
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, syntheticOutboxEventSQL, p.org, p.device, id, at); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	count(0)
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	count(0)
	tx, err = tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= 3; n++ {
		if _, err = tx.Exec(ctx, syntheticOutboxEventSQL, p.org, p.device, fmt.Sprintf("d1000000-0000-4000-8000-%012d", n), at.Add(time.Duration(n)*time.Microsecond)); err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	count(1)
	if _, err = p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity)
 SELECT $1,$2,gen_random_uuid(),$3,'prompt','synthetic-outbox.example.invalid','browser','chrome','observed',1,1,'unknown' FROM generate_series(1,100)`, p.org, p.device, at); err != nil {
		t.Fatal("bulk source insertion did not coalesce safely", err)
	}
	count(1)
	var markerVersion string
	var firstQueued time.Time
	if err = p.admin.QueryRow(ctx, `SELECT xmin::text,queued_at FROM public.readmodel_work WHERE family='shadow'`).Scan(&markerVersion, &firstQueued); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE shadow_events SET model='Synthetic model' WHERE organization_id=$1 AND id=$2`, p.org, id); err != nil {
		t.Fatal(err)
	}
	var nextVersion string
	var nextQueued time.Time
	if err = p.admin.QueryRow(ctx, `SELECT xmin::text,queued_at FROM public.readmodel_work WHERE family='shadow'`).Scan(&nextVersion, &nextQueued); err != nil || nextVersion != markerVersion || !nextQueued.Equal(firstQueued) {
		t.Fatal("pending dirty work was rewritten for each fact change", err)
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM shadow_events WHERE provider='synthetic-outbox.example.invalid'`); err != nil {
		t.Fatal(err)
	}
	count(1)
	if _, err = p.admin.Exec(ctx, `DELETE FROM devices WHERE id=$1`, p.device); err != nil {
		t.Fatal(err)
	}
	count(0)
}

func TestReadmodelOutboxFamiliesNullScopeAndRLS(t *testing.T) {
	p := newProjectionFixture(t)
	installReadmodelOutboxFixture(t, p)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `INSERT INTO devices(id,organization_id,credential_hash,hostname,platform,version,status) VALUES('00000000-0000-0000-0000-000000000000',$1,$2,'Synthetic zero device','test','0.7.0','approved')`, p.org, hash(randomToken())); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	statements := []string{
		`UPDATE shadow_events SET model='Synthetic projection' WHERE organization_id=$1 AND device_id=$2`,
		`INSERT INTO detector_health(organization_id,device_id,id,payload) VALUES($1,$2,gen_random_uuid(),'{}')`,
		`INSERT INTO events(organization_id,device_id,id,occurred_at,provider,action,source,characters,labels) VALUES($1,$2,gen_random_uuid(),now(),'claude.ai','observed','browser',1,'[]')`,
		`INSERT INTO discovery_events(organization_id,device_id,scope,entity_id,kind) VALUES($1,$2,'endpoint','synthetic/outbox','identified')`,
		`INSERT INTO shadow_content(organization_id,device_id,event_id,event_occurred_at,encrypted,expires_at) SELECT $1,$2,id,occurred_at,'\x0102',now()+interval '1 day' FROM shadow_events WHERE organization_id=$1 AND device_id=$2 LIMIT 1`,
		`INSERT INTO audit(organization_id,actor,action,target) SELECT $1,'system','synthetic.outbox','fixture' WHERE $2::uuid IS NOT NULL`,
		`INSERT INTO dlp_decisions(organization_id,channel,policy_fingerprint,device_id,action,delivery,decisions,expires_at) SELECT $1,'browser',repeat('a',64),device,'observe','prepared','[]',now()+interval '1 day' FROM (VALUES(NULL::uuid),('00000000-0000-0000-0000-000000000000'::uuid)) d(device) WHERE $2::uuid IS NOT NULL`,
	}
	for _, statement := range statements {
		if _, err := p.admin.Exec(ctx, statement, p.org, p.device); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := p.admin.Query(ctx, `SELECT family,count(*)::int FROM public.readmodel_work GROUP BY family`)
	if err != nil {
		t.Fatal(err)
	}
	type familyCount struct {
		Family string
		Count  int
	}
	counts, err := pgx.CollectRows(rows, pgx.RowToStructByPos[familyCount])
	if err != nil || len(counts) != 7 {
		t.Fatal("not every source emitted invalidation", counts, err)
	}
	for _, item := range counts {
		want := 1
		if item.Family == "dlp" {
			want = 2
		}
		if item.Count != want {
			t.Fatal("standalone scope collided with an actual zero-UUID device", item)
		}
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM devices WHERE id='00000000-0000-0000-0000-000000000000'`); err != nil {
		t.Fatal(err)
	}
	var standalone int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work WHERE family='dlp' AND NOT device_scoped`).Scan(&standalone); err != nil || standalone != 1 {
		t.Fatal("removing a real zero-UUID device removed standalone work", standalone, err)
	}
	var exposed bool
	if err = p.admin.QueryRow(ctx, `SELECT has_table_privilege($1,'public.readmodel_work','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER') OR has_function_privilege($1,'public.queue_readmodel_change()','EXECUTE') OR has_function_privilege($1,'public.forget_device_readmodel_work()','EXECUTE')`, p.a.config.RuntimeRole).Scan(&exposed); err != nil || exposed {
		t.Fatal("runtime may manipulate the private queue or its triggers", exposed, err)
	}
	other, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Rollback(ctx)
	if _, err = other.Exec(ctx, `SELECT set_config('milvago.organization_id','d1000000-0000-4000-8000-000000000099',true)`); err != nil {
		t.Fatal(err)
	}
	var visible int
	if err = other.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work`).Scan(&visible); err != nil || visible != 0 {
		t.Fatal("queue owner bypassed forced tenant RLS", visible, err)
	}
}

func TestReadmodelOutboxConcurrentPublicationDoesNotLoseDirtyWork(t *testing.T) {
	for _, changedModels := range []bool{false, true} {
		for _, commit := range []bool{true, false} {
			t.Run(fmt.Sprintf("worker_commit_%t_different_models_%t", commit, changedModels), func(t *testing.T) {
				p := newProjectionFixture(t)
				installReadmodelOutboxFixture(t, p)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				at := time.Now().UTC().Truncate(time.Microsecond)
				if _, err := p.admin.Exec(ctx, syntheticOutboxEventSQL, p.org, p.device, "d2000000-0000-4000-8000-000000000001", at); err != nil {
					t.Fatal(err)
				}
				if changedModels {
					if _, err := p.admin.Exec(ctx, `UPDATE shadow_events SET detector='presence' WHERE organization_id=$1 AND id='d2000000-0000-4000-8000-000000000001'`, p.org); err != nil {
						t.Fatal(err)
					}
				}
				worker, err := p.admin.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer worker.Rollback(ctx)
				if _, err = worker.Exec(ctx, `SELECT 1 FROM public.readmodel_work WHERE family='shadow' FOR UPDATE`); err != nil {
					t.Fatal(err)
				}
				var snapshot int
				if err = worker.QueryRow(ctx, `SELECT count(*) FROM shadow_events WHERE provider='synthetic-outbox.example.invalid'`).Scan(&snapshot); err != nil || snapshot != 1 {
					t.Fatal("worker did not read its pre-publication source snapshot", snapshot, err)
				}
				done := make(chan error, 1)
				go func() {
					tx, err := tenantTx(ctx, p.a.db, p.org)
					if err != nil {
						done <- err
						return
					}
					defer tx.Rollback(ctx)
					_, err = tx.Exec(ctx, syntheticOutboxEventSQL, p.org, p.device, "d2000000-0000-4000-8000-000000000002", at)
					if err == nil && changedModels {
						_, err = tx.Exec(ctx, `UPDATE shadow_events SET correlation_id='synthetic-race-correlation',conversation_id='synthetic-race-thread'
 WHERE organization_id=$1 AND id='d2000000-0000-4000-8000-000000000002'`, p.org)
					}
					if err == nil {
						err = tx.Commit(ctx)
					}
					done <- err
				}()
				workerPID := worker.Conn().PgConn().PID()
				for {
					var waiting bool
					if err = p.a.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename=current_user AND $1::integer=ANY(pg_blocking_pids(pid)))`, int32(workerPID)).Scan(&waiting); err != nil {
						t.Fatal(err)
					}
					if waiting {
						break
					}
					select {
					case err := <-done:
						t.Fatal("writer did not wait for the claimed marker", err)
					case <-ctx.Done():
						t.Fatal("no publication race was observed")
					case <-time.After(5 * time.Millisecond):
					}
				}
				if _, err = worker.Exec(ctx, `DELETE FROM public.readmodel_work WHERE family='shadow'`); err != nil {
					t.Fatal(err)
				}
				if commit {
					err = worker.Commit(ctx)
				} else {
					err = worker.Rollback(ctx)
				}
				if err != nil {
					t.Fatal(err)
				}
				if err = <-done; err != nil {
					t.Fatal(err)
				}
				var dirty, facts, models int
				wantModels := 0
				if changedModels {
					wantModels = 2
					if !commit {
						wantModels = 3
					}
				}
				if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_work WHERE family='shadow'),
 (SELECT count(*) FROM shadow_events WHERE provider='synthetic-outbox.example.invalid'),
 (SELECT coalesce(max(dirty_models),-1)::integer FROM readmodel_work WHERE family='shadow')`).Scan(&dirty, &facts, &models); err != nil || dirty != 1 || facts != 2 || models != wantModels {
					t.Fatal("a concurrent source change lost its durable model invalidation", dirty, facts, models, wantModels, err)
				}
			})
		}
	}
}

func TestReadmodelOutboxProducerPinsMarkerUntilSourceCommit(t *testing.T) {
	p := newProjectionFixture(t)
	installReadmodelOutboxFixture(t, p)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := p.admin.Exec(ctx, syntheticOutboxEventSQL, p.org, p.device, "d3000000-0000-4000-8000-000000000001", at); err != nil {
		t.Fatal(err)
	}
	producer, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Rollback(ctx)
	if _, err = producer.Exec(ctx, syntheticOutboxEventSQL, p.org, p.device, "d3000000-0000-4000-8000-000000000002", at); err != nil {
		t.Fatal(err)
	}
	var eligible int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM public.readmodel_work WHERE family='shadow' LIMIT 1 FOR UPDATE SKIP LOCKED) claimed`).Scan(&eligible); err != nil || eligible != 0 {
		t.Fatal("worker claimed a marker before its producer source committed", eligible, err)
	}
	if err = producer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM public.readmodel_work WHERE family='shadow' LIMIT 1 FOR UPDATE SKIP LOCKED) claimed`).Scan(&eligible); err != nil || eligible != 1 {
		t.Fatal("committed producer did not release reconstructible work", eligible, err)
	}
}

func TestReadmodelOutboxMutableSourceQueuesBothUTCWindows(t *testing.T) {
	p := newProjectionFixture(t)
	installReadmodelOutboxFixture(t, p)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT set_config('TimeZone','Pacific/Auckland',true)`); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Hour).Add(20 * time.Minute)
	var id string
	if err = tx.QueryRow(ctx, `INSERT INTO discovery_events(organization_id,device_id,scope,entity_id,kind,occurred_at) VALUES($1,$2,'endpoint','synthetic/moved-outbox','identified',$3) RETURNING id`, p.org, p.device, at).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE discovery_events SET occurred_at=$1 WHERE organization_id=$2 AND id=$3`, at.Add(-time.Hour), p.org, id); err != nil {
		t.Fatal(err)
	}
	var buckets int
	var first, last time.Time
	if err = tx.QueryRow(ctx, `SELECT count(*),min(bucket_start),max(bucket_start) FROM public.readmodel_work WHERE family='discovery'`).Scan(&buckets, &first, &last); err != nil || buckets != 2 || !first.Equal(at.Truncate(time.Hour).Add(-time.Hour)) || !last.Equal(at.Truncate(time.Hour)) {
		t.Fatal("source movement lost its old or new UTC invalidation", buckets, first, last, err)
	}
}

func TestReadmodelOutboxRejectsIncompatibleDefinitions(t *testing.T) {
	for name, statement := range map[string]string{
		"unexpected_policy":   `CREATE POLICY synthetic_open ON public.readmodel_work USING(true)`,
		"wrong_due_index":     `DROP INDEX public.readmodel_work_due; CREATE INDEX readmodel_work_due ON public.readmodel_work(organization_id)`,
		"narrow_default":      `ALTER TABLE public.readmodel_work ALTER COLUMN dirty_models SET DEFAULT 0`,
		"nullable_models":     `ALTER TABLE public.readmodel_work ALTER COLUMN dirty_models DROP NOT NULL`,
		"missing_model_guard": `ALTER TABLE public.readmodel_work DROP CONSTRAINT readmodel_work_dirty_models_check`,
		"weakened_model_guard": `ALTER TABLE public.readmodel_work DROP CONSTRAINT readmodel_work_dirty_models_check;
 ALTER TABLE public.readmodel_work ADD CONSTRAINT readmodel_work_dirty_models_check CHECK(dirty_models BETWEEN 0 AND 7)`,
	} {
		t.Run(name, func(t *testing.T) {
			p := newProjectionFixture(t)
			installReadmodelOutboxFixture(t, p)
			ctx := context.Background()
			tx, err := p.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err = tx.Exec(ctx, statement); err != nil {
				t.Fatal(err)
			}
			if err = initializeReadmodelOutbox(ctx, tx, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err == nil {
				t.Fatal("incompatible queue definition was accepted")
			}
		})
	}
}

func TestReadmodelOutboxRevokesColumnGrants(t *testing.T) {
	p := newProjectionFixture(t)
	installReadmodelOutboxFixture(t, p)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `GRANT UPDATE(queued_at) ON public.readmodel_work TO milvago_runtime;
 GRANT SELECT(family) ON milvago_storage.readmodel_work_h00 TO PUBLIC`); err != nil {
		t.Fatal(err)
	}
	// PostgreSQL's table-level REVOKE also removes its corresponding column
	// grants. Verify convergence rather than treating a repaired grant as failure.
	if err = initializeReadmodelOutbox(ctx, tx, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal("column grants did not converge", err)
	}
	var exposed bool
	if err = tx.QueryRow(ctx, `SELECT has_any_column_privilege($1,'public.readmodel_work','SELECT,INSERT,UPDATE,REFERENCES')
 OR has_any_column_privilege($1,'milvago_storage.readmodel_work_h00','SELECT,INSERT,UPDATE,REFERENCES')`, p.a.config.RuntimeRole).Scan(&exposed); err != nil || exposed {
		t.Fatal("column privileges survived revocation", exposed, err)
	}
}

func TestReadmodelOutboxPreservesOperatorVacuumChoices(t *testing.T) {
	p := newProjectionFixture(t)
	installReadmodelOutboxFixture(t, p)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `ALTER TABLE milvago_storage.readmodel_work_h00 SET(autovacuum_vacuum_scale_factor=0.0001,autovacuum_analyze_scale_factor=0.0001)`); err != nil {
		t.Fatal(err)
	}
	if err = initializeReadmodelOutbox(ctx, tx, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	var preserved bool
	if err = tx.QueryRow(ctx, `SELECT 'autovacuum_vacuum_scale_factor=0.0001'=ANY(reloptions) AND 'autovacuum_analyze_scale_factor=0.0001'=ANY(reloptions) FROM pg_class WHERE oid='milvago_storage.readmodel_work_h00'::regclass`).Scan(&preserved); err != nil || !preserved {
		t.Fatal("queue initialization overwrote operator vacuum settings", preserved, err)
	}
}
