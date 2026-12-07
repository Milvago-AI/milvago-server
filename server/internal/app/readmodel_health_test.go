package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newHealthProjectionFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for range 2 {
		if err = initializeReadmodelHealth(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := p.admin.Exec(context.Background(), `DROP TRIGGER health_projection_hour_fence ON public.detector_health;
 DROP TRIGGER health_projection_report_queue ON public.detector_health;
 DROP FUNCTION public.publish_health_projection_hours(uuid,uuid[],timestamptz[],integer),public.enqueue_health_projection_backfill(uuid,date,integer),public.publish_health_projection_reports(uuid,uuid,timestamptz,integer),public.queue_health_projection_report(),public.queue_health_projection_hour(),public.health_provider_counters(jsonb),public.replace_health_provider_observations(uuid,jsonb,timestamptz),public.readmodel_health_privacy_level(uuid);
 DROP TABLE public.health_provider_observations,public.health_projection_backfills,public.health_projection_work`)
		if err != nil {
			t.Error(err)
		}
	})
	return p, pool
}

func seedHealthProjectionReport(t *testing.T, p *projectionFixture, device, id string, at time.Time, candidates string) {
	t.Helper()
	payload := fmt.Sprintf(`{"window_start":%q,"window_end":%q,"candidates":%s}`, at.Add(-time.Minute).Format(time.RFC3339Nano), at.Format(time.RFC3339Nano), candidates)
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.detector_health(organization_id,device_id,id,received_at,payload) VALUES($1,$2,$3,$4,$5)`, p.org, device, id, at, payload); err != nil {
		t.Fatal(err)
	}
}

func assertHealthProjectionState(t *testing.T, p *projectionFixture, reports, markers, rows, observations int) {
	t.Helper()
	var actual [4]int
	err := p.admin.QueryRow(context.Background(), `SELECT
 (SELECT count(*) FROM public.health_projection_work WHERE organization_id=$1),
 (SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND family='health'),
 (SELECT count(*) FROM public.detector_candidate_observations WHERE organization_id=$1),
 (SELECT coalesce(sum(observations),0) FROM public.detector_candidate_observations WHERE organization_id=$1)`, p.org).Scan(&actual[0], &actual[1], &actual[2], &actual[3])
	if err != nil || actual != [4]int{reports, markers, rows, observations} {
		t.Fatal("health projection custody differs", actual, err)
	}
}

func makeHealthProjectionDue(t *testing.T, p *projectionFixture) {
	t.Helper()
	if _, err := p.admin.Exec(context.Background(), `UPDATE public.readmodel_work SET available_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND family='health'`, p.org); err != nil {
		t.Fatal(err)
	}
}

func TestHealthProjectionBoundedReportsKeepHourUntilFinalPublication(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	for n := 1; n <= 3; n++ {
		seedHealthProjectionReport(t, p, p.device, fmt.Sprintf("00000000-0000-0000-0000-%012d", n), at.Add(time.Duration(n)*time.Second), `[{"domain":"synthetic.example.invalid","count":2},{"domain":"synthetic.example.invalid","count":3}]`)
	}
	// Remove the synchronous compatibility output: the worker must actually
	// reconstruct from retained source, rather than merely acknowledge markers.
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.detector_candidate_observations WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	seedReadmodelWorker(t, p, at.Add(-time.Hour), 90)
	assertHealthProjectionState(t, p, 3, 1, 0, 0)
	for n := 1; n <= 3; n++ {
		makeHealthProjectionDue(t, p)
		pass, err := processHealthProjectionBatch(ctx, pool, p.org, 1)
		if err != nil || !pass.Claimed || pass.Reports != 1 || pass.Candidates != 1 || pass.Complete != (n == 3) || pass.Deferred {
			t.Fatal("bounded report publication", n, pass, err)
		}
		markers := 1
		if n == 3 {
			markers = 0
		}
		assertHealthProjectionState(t, p, 3-n, markers, n, 5*n)
	}
	var shadow int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow'`, p.org).Scan(&shadow); err != nil || shadow == 0 {
		t.Fatal("health consumed unrelated shadow work", shadow, err)
	}
	if pass, err := processHealthProjectionBatch(ctx, pool, p.org, 32); err != nil || pass.Claimed {
		t.Fatal("idle health publication invented work", pass, err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.detector_health WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	assertHealthProjectionState(t, p, 3, 1, 0, 0)
	if pass, err := processHealthProjectionBatch(ctx, pool, p.org, 32); err != nil || !pass.Complete || pass.Reports != 3 || pass.Candidates != 0 {
		t.Fatal("deleted source cleanup was not acknowledged exactly", pass, err)
	}
	assertHealthProjectionState(t, p, 0, 0, 0, 0)
}

func TestHealthProjectionMalformedPayloadRollsBackAndDefersWithoutLosingWork(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	const id = "00000000-0000-0000-0000-000000000000"
	seedHealthProjectionReport(t, p, p.device, id, at, `[{"domain":"synthetic.example.invalid","count":-1}]`)
	assertHealthProjectionState(t, p, 1, 1, 1, -1)
	pass, err := processHealthProjectionBatch(ctx, pool, p.org, 1)
	if err == nil || !pass.Deferred || !pass.Claimed || pass.Reports != 0 || pass.Candidates != 0 || pass.Complete {
		t.Fatal("malformed source was acknowledged or partially published", pass, err)
	}
	assertHealthProjectionState(t, p, 1, 1, 1, -1)
	var attempts int
	if err = p.admin.QueryRow(ctx, `SELECT attempts FROM public.readmodel_work WHERE organization_id=$1 AND family='health'`, p.org).Scan(&attempts); err != nil || attempts != 1 {
		t.Fatal("failed publication has no durable retry", attempts, err)
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.detector_health WHERE organization_id=$1 AND id=$2`, p.org, id); err != nil {
		t.Fatal(err)
	}
	makeHealthProjectionDue(t, p)
	if pass, err = processHealthProjectionBatch(ctx, pool, p.org, 1); err != nil || !pass.Complete || pass.Reports != 1 || pass.Candidates != 0 {
		t.Fatal("source removal did not unblock durable retry", pass, err)
	}
	assertHealthProjectionState(t, p, 0, 0, 0, 0)
}

func TestHealthProjectionRejectsPartialProducerAndUnprivilegedPublication(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	seedHealthProjectionReport(t, p, p.device, "00000000-0000-0000-0000-000000000001", at, `null`)
	for _, trigger := range []string{"health_projection_hour_fence", "health_projection_report_queue"} {
		if _, err := p.admin.Exec(ctx, `ALTER TABLE public.detector_health DISABLE TRIGGER `+pgx.Identifier{trigger}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		if pass, err := processHealthProjectionBatch(ctx, pool, p.org, 1); err == nil || pass.Claimed || pass.Deferred {
			t.Fatal("partial producer acknowledged work", trigger, pass, err)
		}
		assertHealthProjectionState(t, p, 1, 1, 0, 0)
		if _, err := p.admin.Exec(ctx, `ALTER TABLE public.detector_health ENABLE TRIGGER `+pgx.Identifier{trigger}.Sanitize()); err != nil {
			t.Fatal(err)
		}
	}
	if pass, err := processHealthProjectionBatch(ctx, p.a.db, p.org, 1); err == nil || pass.Claimed {
		t.Fatal("API runtime published private health work", pass, err)
	}
	if pass, err := processHealthProjectionBatch(ctx, pool, "00000000-0000-0000-0000-000000000099", 1); err != nil && !errors.Is(err, pgx.ErrNoRows) || pass.Claimed {
		t.Fatal("cross-organization health work leaked", pass, err)
	}
	for _, limit := range []int{0, 33} {
		if _, err := processHealthProjectionBatch(ctx, nil, p.org, limit); err == nil {
			t.Fatal("invalid health bound accepted", limit)
		}
	}
	for _, org := range []string{"", "not-a-uuid", "' OR true --"} {
		if _, err := processHealthProjectionBatch(ctx, nil, org, 1); err == nil {
			t.Fatal("invalid health organization accepted")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if pass, err := processHealthProjectionBatch(canceled, pool, p.org, 1); !errors.Is(err, context.Canceled) || pass.Claimed {
		t.Fatal("cancellation published health work", pass, err)
	}
	assertHealthProjectionState(t, p, 1, 1, 0, 0)
	if pass, err := processHealthProjectionBatch(ctx, pool, p.org, 1); err != nil || !pass.Complete || pass.Reports != 1 {
		t.Fatal("restored producer did not recover", pass, err)
	}
}

func TestHealthProjectionConcurrentSourceDeleteQueuesAfterCommittedPublication(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	const report = "00000000-0000-0000-0000-000000000001"
	seedHealthProjectionReport(t, p, p.device, report, at, `[{"domain":"synthetic.example.invalid","count":5}]`)
	tx, err := beginReadmodelWork(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	claims, err := claimReadmodelBatchFamily(ctx, tx, p.org, 1, 0, false, "health")
	if err != nil || len(claims) != 1 {
		t.Fatal("missing concurrent health claim", claims, err)
	}
	var reports int
	var candidates int64
	var complete bool
	if err = tx.QueryRow(ctx, `SELECT reports,candidates,complete FROM public.publish_health_projection_reports($1,$2,$3,1)`, p.org, p.device, claims[0].Bucket.Start).Scan(&reports, &candidates, &complete); err != nil || reports != 1 || candidates != 1 || !complete {
		t.Fatal("uncommitted publication", reports, candidates, complete, err)
	}
	pid := tx.Conn().PgConn().PID()
	producer, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Close(context.Background())
	if _, err = producer.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, p.org); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		tag, err := producer.Exec(ctx, `DELETE FROM public.detector_health WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, report)
		if err == nil && tag.RowsAffected() != 1 {
			err = errors.New("concurrent health producer did not delete its exact source")
		}
		done <- err
	}()
	joined := false
	defer func() {
		cancel()
		rollbackReadmodelWork(tx)
		if !joined {
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Error("concurrent health producer did not join")
			}
		}
	}()
	for {
		var blocked bool
		if err = p.admin.QueryRow(ctx, `SELECT $1::integer=ANY(pg_blocking_pids($2::integer))`, int32(pid), int32(producer.PgConn().PID())).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case err := <-done:
			joined = true
			t.Fatal("source delete bypassed uncommitted hour fence", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		joined = true
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	assertHealthProjectionState(t, p, 1, 1, 0, 0)
	if pass, err := processHealthProjectionBatch(ctx, pool, p.org, 1); err != nil || !pass.Complete || pass.Reports != 1 || pass.Candidates != 0 {
		t.Fatal("later source deletion was lost", pass, err)
	}
	assertHealthProjectionState(t, p, 0, 0, 0, 0)
}

func TestHealthProjectionNativeCandidateBoundAndZeroDeviceRemainExact(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	const zero = "00000000-0000-0000-0000-000000000000"
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,decode(repeat('ab',32),'hex'),'Synthetic health host','test','test','approved')`, p.org, zero); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	candidates := make([]string, 129)
	for n := range candidates {
		candidates[n] = fmt.Sprintf(`{"domain":"service%d.example.invalid","count":1000000}`, n)
	}
	seedHealthProjectionReport(t, p, zero, zero, at, "["+strings.Join(candidates[:128], ",")+"]")
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.detector_candidate_observations WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := processHealthProjectionBatch(ctx, pool, p.org, 1); err != nil || !pass.Complete || pass.Reports != 1 || pass.Candidates != 128 {
		t.Fatal("zero device or full candidate bound lost", pass, err)
	}
	assertHealthProjectionState(t, p, 0, 0, 128, 128000000)
	seedHealthProjectionReport(t, p, zero, "00000000-0000-0000-0000-000000000001", at.Add(time.Second), "["+strings.Join(candidates, ",")+"]")
	if pass, err := processHealthProjectionBatch(ctx, pool, p.org, 1); err == nil || !pass.Deferred || pass.Reports != 0 || pass.Candidates != 0 {
		t.Fatal("oversized retained candidate array was acknowledged", pass, err)
	}
	assertHealthProjectionState(t, p, 1, 1, 257, 257000000)
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.detector_health WHERE organization_id=$1 AND device_id=$2`, p.org, zero); err != nil {
		t.Fatal(err)
	}
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionBatch(ctx, pool, p.org, 32); err != nil || !pass.Complete || pass.Reports != 2 || pass.Candidates != 0 {
		t.Fatal("zero device deletion cleanup lost", pass, err)
	}
	assertHealthProjectionState(t, p, 0, 0, 0, 0)
}

func TestHealthProjectionCompressedOversizedSourceCannotBypassLogicalByteBound(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	const id = "00000000-0000-0000-0000-000000000001"
	seedHealthProjectionReport(t, p, p.device, id, at, `[{"domain":"synthetic.example.invalid","count":5}]`)
	if _, err := p.admin.Exec(ctx, `UPDATE public.detector_health SET payload=jsonb_set(payload,'{padding}',to_jsonb(repeat('x',2097152))) WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, id); err != nil {
		t.Fatal(err)
	}
	var compressed, logical int
	if err := p.admin.QueryRow(ctx, `SELECT pg_column_size(payload),octet_length(payload::text) FROM public.detector_health WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, id).Scan(&compressed, &logical); err != nil || compressed >= 1048576 || logical <= 1048576 {
		t.Fatal("fixture does not distinguish compressed and logical bounds", compressed, logical, err)
	}
	if pass, err := processHealthProjectionBatch(ctx, pool, p.org, 1); err == nil || !pass.Deferred || pass.Reports != 0 || pass.Candidates != 0 {
		t.Fatal("compressed oversized source was acknowledged", pass, err)
	}
	assertHealthProjectionState(t, p, 1, 1, 1, 5)
}

func TestHealthProjectionRetainedOldFactsStillLeaveCleanupWork(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1097).Add(time.Minute)
	for _, table := range []string{"detector_health", "detector_candidate_observations"} {
		if err := prepareFactStorageDay(ctx, p.admin, table, at.Truncate(24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	seedHealthProjectionReport(t, p, p.device, "00000000-0000-0000-0000-000000000001", at, `[{"domain":"synthetic.example.invalid","count":5}]`)
	assertHealthProjectionState(t, p, 1, 1, 1, 5)
	if pass, err := processHealthProjectionBatch(ctx, pool, p.org, 1); err != nil || !pass.Complete || pass.Reports != 1 || pass.Candidates != 1 {
		t.Fatal("physical old source lost its invalidation", pass, err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.detector_health WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	assertHealthProjectionState(t, p, 1, 1, 0, 0)
	if pass, err := processHealthProjectionBatch(ctx, pool, p.org, 1); err != nil || !pass.Complete || pass.Reports != 1 {
		t.Fatal("physical old source cleanup was lost", pass, err)
	}
	assertHealthProjectionState(t, p, 0, 0, 0, 0)
}

func TestHealthProjectionInitializationRejectsDirectSourceAuthority(t *testing.T) {
	p, _ := newHealthProjectionFixture(t)
	ctx := context.Background()
	for _, grant := range []string{
		`GRANT SELECT(payload) ON public.detector_health TO milvago_projector`,
		`GRANT DELETE ON public.detector_health TO milvago_projector`,
		`GRANT SELECT ON public.detector_candidate_observations TO milvago_projector`,
		`GRANT UPDATE(domain) ON public.detector_candidate_observations TO milvago_projector`,
	} {
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer rollbackReadmodelWork(tx)
			if _, err = tx.Exec(ctx, grant); err != nil {
				t.Fatal(err)
			}
			if err = initializeReadmodelHealth(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
				t.Fatal("health initialization accepted direct source authority", grant)
			}
		}()
	}
}

func TestHealthProjectionUnknownReportQueueCascadeDefersWithoutDeletingArtifacts(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	seedHealthProjectionReport(t, p, p.device, "00000000-0000-0000-0000-000000000001", at, `[{"domain":"synthetic.example.invalid","count":5}]`)
	if _, err := p.admin.Exec(ctx, `CREATE TABLE public.synthetic_health_dependents(organization_id uuid,device_id uuid,report_id uuid,received_at timestamptz,
 FOREIGN KEY(organization_id,device_id,report_id,received_at) REFERENCES public.health_projection_work(organization_id,device_id,report_id,received_at) ON DELETE CASCADE)`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TABLE IF EXISTS public.synthetic_health_dependents`); err != nil {
			t.Error(err)
		}
	})
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.synthetic_health_dependents SELECT organization_id,device_id,report_id,received_at FROM public.health_projection_work WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := processHealthProjectionBatch(ctx, pool, p.org, 1); err == nil || !pass.Deferred || pass.Reports != 0 || pass.Candidates != 0 {
		t.Fatal("unknown report queue cascade was acknowledged", pass, err)
	}
	assertHealthProjectionState(t, p, 1, 1, 1, 5)
	var artifacts int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.synthetic_health_dependents`).Scan(&artifacts); err != nil || artifacts != 1 {
		t.Fatal("failed health publication deleted unknown artifacts", artifacts, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP TABLE public.synthetic_health_dependents`); err != nil {
		t.Fatal(err)
	}
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionBatch(ctx, pool, p.org, 1); err != nil || !pass.Complete || pass.Reports != 1 || pass.Candidates != 1 {
		t.Fatal("restored health dependency contract did not recover", pass, err)
	}
}

func TestHealthProjectionSourceDeleteLockDefersBeforeForeignKeyPublication(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	const report = "00000000-0000-0000-0000-000000000001"
	seedHealthProjectionReport(t, p, p.device, report, at, `[{"domain":"synthetic.example.invalid","count":5}]`)
	holder, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(context.Background())
	if _, err = holder.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, p.org); err != nil {
		t.Fatal(err)
	}
	tx, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	// DELETE obtains this row lock before its BEFORE hour fence runs. A
	// publisher must reject it immediately, before its own FK INSERT can wait.
	var locked string
	if err = tx.QueryRow(ctx, `SELECT id::text FROM public.detector_health WHERE organization_id=$1 AND device_id=$2 AND id=$3 FOR UPDATE`, p.org, p.device, report).Scan(&locked); err != nil || locked != report {
		t.Fatal("source delete lock was not held", locked, err)
	}
	pass, err := processHealthProjectionBatch(ctx, pool, p.org, 1)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "55P03" || !strings.Contains(failure.Message, "could not obtain lock on row in relation") || !pass.Deferred || pass.Reports != 0 || pass.Candidates != 0 {
		t.Fatal("health publisher waited on a native FK behind its own hour fence", pass, err)
	}
	assertHealthProjectionState(t, p, 1, 1, 1, 5)
	if _, err = tx.Exec(ctx, `DELETE FROM public.detector_health WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, report); err != nil {
		t.Fatal("deferred publisher retained a conflicting source/hour lock", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionBatch(ctx, pool, p.org, 1); err != nil || !pass.Complete || pass.Reports != 1 || pass.Candidates != 0 {
		t.Fatal("source delete cleanup did not recover", pass, err)
	}
	assertHealthProjectionState(t, p, 0, 0, 0, 0)
}
