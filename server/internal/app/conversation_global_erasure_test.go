package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func seedConversationErasureSource(t *testing.T, p *projectionFixture, at time.Time, count int) {
	t.Helper()
	prepareFixtureFactDay(t, p.admin, at)
	tx := beginConversationRawStateWork(t, p)
	for n := 1; n <= count; n++ {
		seedGlobalSource(t, p, tx, n, at.Add(time.Duration(n)*time.Minute), "prompt", "synthetic-erasure-link", "")
	}
	if _, err := tx.Exec(context.Background(), `UPDATE public.shadow_events SET collaborator_id=$3,user_key='synthetic-erasure-account'
 WHERE organization_id=$1 AND device_id=$2 AND occurred_at>=$4 AND occurred_at<$4+interval '1 hour'`, p.org, p.device, p.subject, at); err != nil {
		t.Fatal(err)
	}
	publishGlobalSource(t, p, tx, at)
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func assertConversationErasureSource(t *testing.T, p *projectionFixture, day time.Time, facts, markers int) {
	t.Helper()
	ctx := context.Background()
	var actual, erased int
	if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND collaborator_id=$3 AND occurred_at>=$4 AND occurred_at<$4+interval '24 hours'),
 (SELECT count(*) FROM public.shadow_erased_events WHERE organization_id=$1 AND device_id=$2 AND event_id::text LIKE 'd7820000-%')`, p.org, p.device, p.subject, day).Scan(&actual, &erased); err != nil || actual != facts || erased != markers {
		t.Fatal("erasure changed its source scope, marker bound or rollback", actual, erased, facts, markers, err)
	}
	tx := beginConversationRawStateWork(t, p)
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	rollbackReadmodelWork(tx)
}

func TestConversationGlobalErasureCheckpointCommitsWithFactsReferencesAndEmptyDay(t *testing.T) {
	for _, references := range []bool{false, true} {
		name := "facts"
		if references {
			name = "references"
		}
		t.Run(name, func(t *testing.T) {
			p, _ := newConversationGlobalWorkerFixture(t)
			ctx := context.Background()
			day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
			at := day.Add(8 * time.Hour)
			seedConversationErasureSource(t, p, at, 2)
			if references {
				if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_event_links(organization_id,device_id,event_id,event_occurred_at,id,occurred_at)
 VALUES($1,$2,'d7820000-0000-4000-8000-000000000001',$3,'d7899000-0000-4000-8000-000000000001',$3)`, p.org, p.device, at.Add(time.Minute)); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := p.admin.Exec(ctx, `CREATE TABLE public.synthetic_erasure_checkpoint(organization_id uuid PRIMARY KEY,passes bigint NOT NULL,facts bigint NOT NULL,refs bigint NOT NULL);
 INSERT INTO public.synthetic_erasure_checkpoint VALUES($1,0,0,0)`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := p.admin.Exec(context.Background(), `DROP TABLE public.synthetic_erasure_checkpoint`); err != nil {
					t.Error(err)
				}
			})
			fault := errors.New("synthetic erasure checkpoint failure")
			fail := true
			called := 0
			checkpoint := func(ctx context.Context, tx pgx.Tx, pass conversationErasurePass) error {
				called++
				if pass.Waiting || pass.Facts > 0 && pass.References > 0 {
					t.Error("checkpoint mixed source and reference commits or ran while waiting", pass)
				}
				if _, err := tx.Exec(ctx, `UPDATE public.synthetic_erasure_checkpoint SET passes=passes+1,facts=facts+$2,refs=refs+$3 WHERE organization_id=$1`, p.org, pass.Facts, pass.References); err != nil {
					return err
				}
				if fail {
					return fault
				}
				return nil
			}
			if _, err := eraseConversationGlobalSubjectDayBatchWithCheckpoint(ctx, p.admin, p.org, p.subject, p.device, day, 2, checkpoint); !errors.Is(err, fault) {
				t.Fatal("checkpoint failure did not abort its erasure transaction", err)
			}
			assertConversationErasureSource(t, p, day, 2, 0)
			var passes, facts, refs, audits int
			if err := p.admin.QueryRow(ctx, `SELECT passes,facts,refs,(SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='privacy.erase.batch') FROM public.synthetic_erasure_checkpoint WHERE organization_id=$1`, p.org).Scan(&passes, &facts, &refs, &audits); err != nil || passes != 0 || facts != 0 || refs != 0 || audits != 0 || called != 1 {
				t.Fatal("failed checkpoint retained progress or audit", passes, facts, refs, audits, called, err)
			}
			fail = false
			if references {
				pass, err := eraseConversationGlobalSubjectDayBatchWithCheckpoint(ctx, p.admin, p.org, p.subject, p.device, day, 2, checkpoint)
				if err != nil || pass.References != 1 || pass.Facts != 0 || pass.SourceExhausted {
					t.Fatal("reference checkpoint did not commit its separate batch", pass, err)
				}
				assertConversationErasureSource(t, p, day, 2, 0)
			}
			pass, err := eraseConversationGlobalSubjectDayBatchWithCheckpoint(ctx, p.admin, p.org, p.subject, p.device, day, 2, checkpoint)
			if err != nil || pass.Waiting || pass.Facts != 2 || pass.References != 0 || !pass.SourceExhausted {
				t.Fatal("fact checkpoint did not commit exact bounded progress", pass, err)
			}
			assertConversationErasureSource(t, p, day, 0, 2)
			pass, err = eraseConversationGlobalSubjectDayBatchWithCheckpoint(ctx, p.admin, p.org, p.subject, p.device, day, 2, checkpoint)
			if err != nil || pass.Waiting || pass.Facts != 0 || pass.References != 0 || !pass.SourceExhausted {
				t.Fatal("empty-day checkpoint did not commit its exhausted cursor", pass, err)
			}
			wantPasses, wantRefs := 2, 0
			if references {
				wantPasses, wantRefs = 3, 1
			}
			if err := p.admin.QueryRow(ctx, `SELECT passes,facts,refs FROM public.synthetic_erasure_checkpoint WHERE organization_id=$1`, p.org).Scan(&passes, &facts, &refs); err != nil || passes != wantPasses || facts != 2 || refs != wantRefs {
				t.Fatal("erasure checkpoint duplicated or lost committed progress", passes, facts, refs, err)
			}
			if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day)
 VALUES($1,17,'preparing',$2) ON CONFLICT(organization_id) DO UPDATE SET phase='preparing',retiring_day=excluded.retiring_day`, p.org, day); err != nil {
				t.Fatal(err)
			}
			before := called
			pass, err = eraseConversationGlobalSubjectDayBatchWithCheckpoint(ctx, p.admin, p.org, p.subject, p.device, day, 2, checkpoint)
			if err != nil || !pass.Waiting || called != before {
				t.Fatal("waiting retirement advanced the job checkpoint", pass, called, before, err)
			}
		})
	}
}

func TestConversationGlobalErasureCommitsBoundedSourceMarkersViewsAndAuditTogether(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	at := day.Add(8 * time.Hour)
	seedConversationErasureSource(t, p, at, 3)
	// An anonymous member of the same correlation must survive identity erasure.
	tx := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, tx, 9, at.Add(9*time.Minute), "response", "synthetic-erasure-link", "synthetic-retained-thread")
	publishGlobalSource(t, p, tx, at)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_work SET dirty_models=3 WHERE organization_id=$1 AND device_id=$2 AND family='shadow' AND bucket_start=$3`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_erasure_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN IF NEW.action='privacy.erase.batch' THEN RAISE EXCEPTION 'synthetic erasure audit failure'; END IF; RETURN NEW; END $f$;
 CREATE TRIGGER synthetic_erasure_audit_failure BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.synthetic_erasure_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	if _, err := eraseConversationGlobalSubjectDayBatch(ctx, p.admin, p.org, p.subject, p.device, day, 2); err == nil {
		t.Fatal("erasure committed without its audit")
	}
	assertConversationErasureSource(t, p, day, 3, 0)
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER synthetic_erasure_audit_failure ON public.audit; DROP FUNCTION public.synthetic_erasure_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	for i, remaining := range []int{1, 0} {
		pass, err := eraseConversationGlobalSubjectDayBatch(ctx, p.admin, p.org, p.subject, p.device, day, 2)
		want := int64(2 - i)
		if err != nil || pass.Waiting || pass.Facts != want || pass.References != 0 || pass.SourceExhausted != (remaining == 0) {
			t.Fatal("bounded erasure did not finish exactly its captured facts", pass, err)
		}
		assertConversationErasureSource(t, p, day, remaining, 3-remaining)
	}
	var anonymous, presencePending, globalPending, audited int
	if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000009'),
 (SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND device_id=$2 AND family='shadow' AND bucket_start=$3 AND dirty_models=1),
 (SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND device_id=$2 AND family='shadow' AND bucket_start=$3 AND (dirty_models&2)=2),
 (SELECT coalesce(sum((details->>'events')::integer),0) FROM public.audit WHERE organization_id=$1 AND action='privacy.erase.batch')`, p.org, p.device, at).Scan(&anonymous, &presencePending, &globalPending, &audited); err != nil || anonymous != 1 || presencePending != 1 || globalPending != 0 || audited != 3 {
		t.Fatal("erasure lost anonymous facts, presence invalidation or audit", anonymous, presencePending, globalPending, audited, err)
	}
}

func TestConversationGlobalErasureDrainsReferencesBeforeDeletingSource(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	at := day.Add(8 * time.Hour)
	seedConversationErasureSource(t, p, at, 1)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_event_links(organization_id,device_id,event_id,event_occurred_at,id,occurred_at)
 SELECT $1,$2,'d7820000-0000-4000-8000-000000000001',$3,('d7880000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$3 FROM generate_series(1,5001)n`, p.org, p.device, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int64{5000, 1} {
		pass, err := eraseConversationGlobalSubjectDayBatch(ctx, p.admin, p.org, p.subject, p.device, day, 1)
		if err != nil || pass.Waiting || pass.Facts != 0 || pass.SourceExhausted || pass.References != want {
			t.Fatal("DLP reference collection exceeded one bounded commit", pass, err)
		}
		assertConversationErasureSource(t, p, day, 1, 0)
	}
	pass, err := eraseConversationGlobalSubjectDayBatch(ctx, p.admin, p.org, p.subject, p.device, day, 1)
	if err != nil || pass.Waiting || pass.Facts != 1 || !pass.SourceExhausted || pass.References != 0 {
		t.Fatal("source did not follow fully drained DLP references", pass, err)
	}
	assertConversationErasureSource(t, p, day, 0, 1)
}

func TestConversationGlobalErasureDefersRetirementAndBusyDeviceAndRejectsResidualStages(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	seedConversationErasureSource(t, p, day.Add(8*time.Hour), 1)
	for _, phase := range []string{"preparing", "committed"} {
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day)
 VALUES($1,17,$2,$3) ON CONFLICT(organization_id) DO UPDATE SET generation=17,phase=excluded.phase,retiring_day=excluded.retiring_day`, p.org, phase, day); err != nil {
			t.Fatal(err)
		}
		pass, err := eraseConversationGlobalSubjectDayBatch(ctx, p.admin, p.org, p.subject, p.device, day, 1)
		if err != nil || !pass.Waiting || pass.Facts != 0 || pass.References != 0 || pass.SourceExhausted {
			t.Fatal("erasure mutated a retirement view", phase, pass, err)
		}
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='idle',retiring_day=NULL WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	connection, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(ctx)
	holder, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('milvago.global-conversation/device/'||$1::text||'/'||$2::text,0))`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	pass, err := eraseConversationGlobalSubjectDayBatch(ctx, p.admin, p.org, p.subject, p.device, day, 1)
	if err != nil || !pass.Waiting || pass.Facts != 0 {
		t.Fatal("erasure waited for a busy device", pass, err)
	}
	rollbackReadmodelWork(holder)
	if _, err = p.admin.Exec(ctx, `UPDATE public.readmodel_conversation_raw SET staged_generation=17 WHERE organization_id=$1 AND device_id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	_, err = eraseConversationGlobalSubjectDayBatch(ctx, p.admin, p.org, p.subject, p.device, day, 1)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "55000" {
		t.Fatal("erasure accepted idle roots with residual retirement views", err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.readmodel_conversation_raw SET staged_generation=NULL WHERE organization_id=$1 AND device_id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	assertConversationErasureSource(t, p, day, 1, 0)
}

func TestConversationGlobalErasureValidatesBeforeConnectingAndRejectsRuntime(t *testing.T) {
	day := time.Now().UTC().Truncate(24 * time.Hour)
	id := "d7890000-0000-4000-8000-000000000001"
	for _, maximum := range []int{0, -1, 5001} {
		if _, err := eraseConversationGlobalSubjectDayBatch(context.Background(), nil, id, id, id, day, maximum); err == nil {
			t.Fatal("invalid root bound reached the database")
		}
	}
	if _, err := eraseConversationGlobalSubjectDayBatch(context.Background(), nil, id, id, id, day.Add(time.Minute), 1); err == nil {
		t.Fatal("non-UTC-day scope reached the database")
	}
	if _, err := eraseConversationGlobalSubjectDayBatch(context.Background(), nil, "invalid", id, id, day, 1); err == nil {
		t.Fatal("malformed organization reached the database")
	}
	p, projector := newConversationGlobalWorkerFixture(t)
	for _, pool := range []*pgxpool.Pool{p.a.db, projector} {
		if pass, err := eraseConversationGlobalSubjectDayBatch(context.Background(), pool, p.org, p.subject, p.device, day, 1); err == nil || pass.Facts != 0 || pass.References != 0 || pass.SourceExhausted {
			t.Fatal("restricted credentials obtained erasure ownership", pass, err)
		}
	}
}

func TestConversationGlobalErasureRepairsSourceEmptyDirtyDayWithoutTouchingNextDay(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	at := day.Add(8 * time.Hour)
	seedConversationErasureSource(t, p, at, 1)
	prepareFixtureFactDay(t, p.admin, at.Add(24*time.Hour))
	tx := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, tx, 10, at.Add(24*time.Hour), "prompt", "", "synthetic-next-day")
	if _, err := tx.Exec(ctx, `UPDATE public.shadow_events SET collaborator_id=$2 WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000010';
 DELETE FROM public.shadow_events WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000001'`, pgx.QueryExecModeSimpleProtocol, p.org, p.subject); err != nil {
		t.Fatal(err)
	}
	publishGlobalSource(t, p, tx, at.Add(24*time.Hour))
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	pass, err := eraseConversationGlobalSubjectDayBatch(ctx, p.admin, p.org, p.subject, p.device, day, 1)
	if err != nil || pass.Waiting || !pass.SourceExhausted || pass.Facts != 0 || pass.References != 0 {
		t.Fatal("source-empty day failed to repair its stale metadata", pass, err)
	}
	assertConversationErasureSource(t, p, day, 0, 0)
	var next, pending int
	if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000010'),
 (SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND device_id=$2 AND family='shadow' AND bucket_start=$3 AND (dirty_models&2)=2)`, p.org, p.device, at).Scan(&next, &pending); err != nil || next != 1 || pending != 0 {
		t.Fatal("source-empty erasure crossed its day or left a global invalidation", next, pending, err)
	}
}

func TestConversationGlobalErasureSkipsBusyReferenceWithoutSourceCascade(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	at := day.Add(8 * time.Hour)
	seedConversationErasureSource(t, p, at, 1)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_event_links(organization_id,device_id,event_id,event_occurred_at,id,occurred_at)
 VALUES($1,$2,'d7820000-0000-4000-8000-000000000001',$3,'d7880000-0000-4000-8000-000000000001',$3)`, p.org, p.device, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	connection, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(ctx)
	holder, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	var locked int
	if err = holder.QueryRow(ctx, `SELECT 1 FROM public.dlp_event_links WHERE organization_id=$1 FOR UPDATE`, p.org).Scan(&locked); err != nil || locked != 1 {
		t.Fatal(err)
	}
	pass, err := eraseConversationGlobalSubjectDayBatch(ctx, p.admin, p.org, p.subject, p.device, day, 1)
	if err != nil || !pass.Waiting || pass.Facts != 0 || pass.References != 0 || pass.SourceExhausted {
		t.Fatal("busy reference allowed an unbounded source cascade", pass, err)
	}
	rollbackReadmodelWork(holder)
	assertConversationErasureSource(t, p, day, 1, 0)
}

func TestConversationGlobalErasureForgetsSharedPrivateAccountKeysBeforeCompletion(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	at := day.Add(8 * time.Hour)
	seedConversationErasureSource(t, p, at, 2)
	tx := beginConversationRawStateWork(t, p)
	if _, err := tx.Exec(ctx, `UPDATE public.shadow_events SET detector='presence',
 collaborator_id=CASE WHEN id='d7820000-0000-4000-8000-000000000001' THEN $3::uuid ELSE NULL END
 WHERE organization_id=$1 AND device_id=$2 AND occurred_at>=$4 AND occurred_at<$4+interval '1 hour'`, p.org, p.device, p.subject, at); err != nil {
		t.Fatal(err)
	}
	if err := rebuildPresenceBuckets(ctx, tx, []readmodelBucket{{OrganizationID: p.org, DeviceID: p.device, DeviceScoped: true, Family: "shadow", Start: at}}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	keys := func(want int) {
		t.Helper()
		var count int
		if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.readmodel_presence_account_hours WHERE organization_id=$1 AND user_key='synthetic-erasure-account')+
 (SELECT count(*) FROM public.readmodel_presence_account_days WHERE organization_id=$1 AND user_key='synthetic-erasure-account')`, p.org).Scan(&count); err != nil || count != want {
			t.Fatal("private shared account keys outlived erasure or were not seeded", count, want, err)
		}
	}
	keys(2)
	pass, err := eraseConversationGlobalSubjectDayBatch(ctx, p.admin, p.org, p.subject, p.device, day, 1)
	if err != nil || pass.Waiting || !pass.SourceExhausted || pass.Facts != 1 {
		t.Fatal(pass, err)
	}
	keys(0)
	assertConversationErasureSource(t, p, day, 0, 1)
	var anonymous int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000002' AND collaborator_id IS NULL`, p.org).Scan(&anonymous); err != nil || anonymous != 1 {
		t.Fatal("shared account cleanup deleted another subject's source fact", anonymous, err)
	}
}
