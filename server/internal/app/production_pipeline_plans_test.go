package app

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The shipped path packs the queued facts into a single JSON batch.
// Compare it with the original individual statements only in this fixture.
// Keep the real transaction, delivery context and final presence update.
type productionPipelinePlanTx struct {
	pgx.Tx
	mode  string
	t     *testing.T
	facts *pgx.Batch
}

func (t *productionPipelinePlanTx) SendBatch(ctx context.Context, batch *pgx.Batch) pgx.BatchResults {
	if t.facts == nil {
		// Forward policy and identity reads unchanged before the write phase.
		return t.Tx.SendBatch(ctx, batch)
	}
	if t.facts.Len() != 100 || batch.Len() != 2 ||
		batch.QueuedQueries[0].SQL != ingestBatchWriterCallSQL ||
		batch.QueuedQueries[1].SQL != ingestPipelinePresenceCallSQL {
		t.t.Fatal("unexpected production ingestion batch")
	}
	if t.mode == "scoped_generic" {
		return t.Tx.SendBatch(ctx, batch)
	}
	if t.mode == "force_generic_plan" {
		if _, err := t.Tx.Exec(ctx, `SET LOCAL plan_cache_mode=force_generic_plan`); err != nil {
			t.t.Fatal(err)
		}
	}
	var reference pgx.Batch
	for _, query := range t.facts.QueuedQueries {
		if query.SQL != ingestPipelineCallSQL || len(query.Arguments) != len(ingestBatchFields)+2 {
			t.t.Fatal("unexpected individual ingestion fact")
		}
		reference.Queue(productionPipelineReferenceSQL, query.Arguments...)
	}
	presence := batch.QueuedQueries[1]
	reference.Queue(presence.SQL, presence.Arguments...)
	return t.Tx.SendBatch(ctx, &reference)
}

func TestProductionPipelinePlanModes(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_PIPELINE_PLAN_MODES") != "1" {
		t.Skip("requires isolated full-horizon INSERT plan comparison")
	}
	x := newIngestBatchFixture(t)
	f := x.f
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	// Teardown each closed parent in a separate transaction, like the existing
	// horizon fixture, rather than locking every descendant in one DROP SCHEMA.
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 120*time.Second)
		defer stop()
		for _, parent := range []string{"shadow_content", "dlp_decisions", "detector_candidate_observations", "discovery_events", "detector_health", "events", "audit", "shadow_events"} {
			if _, err := f.admin.Exec(cleanup, `DROP TABLE IF EXISTS `+pgx.Identifier{"public", parent}.Sanitize()+` CASCADE`); err != nil {
				t.Error("pipeline horizon fixture teardown", parent, err)
			}
		}
	})
	started := time.Now()
	migrated, err := OpenDatabase(ctx, f.a.config)
	if err != nil {
		t.Fatal("pipeline production horizon could not initialize", err)
	}
	migrated.Close()
	if err = initializeRuntimeReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	partitions := assertProductionDailyHorizon(t, ctx, f.admin)
	t.Logf("pipeline_plan_comparison daily_partitions=%d setup=%s; isolated component diagnostic, not fleet capacity evidence", partitions, time.Since(started))
	cfg := f.a.db.Config().Copy()
	cfg.MaxConns, cfg.MinConns = 1, 0
	single, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(single.Close)
	var revision int64
	if err = f.admin.QueryRow(ctx, `SELECT max(revision) FROM detection_catalogs`).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	host := productionPresenceProvider(t, f, revision)
	for pass, mode := range []string{"force_custom_plan", "force_generic_plan", "scoped_generic", "force_custom_plan", "scoped_generic", "force_custom_plan", "scoped_generic", "scoped_generic"} {
		if pass == 2 {
			if _, err = f.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_fact_check_plan_guard() RETURNS trigger LANGUAGE plpgsql AS $check$
 BEGIN IF current_setting('plan_cache_mode')<>'force_custom_plan' THEN RAISE EXCEPTION 'unsafe scoped check mode'; END IF; RETURN NEW; END $check$;
 REVOKE ALL ON FUNCTION public.synthetic_fact_check_plan_guard() FROM PUBLIC;
 CREATE TRIGGER synthetic_fact_check_plan_guard BEFORE INSERT ON public.shadow_events
 FOR EACH ROW EXECUTE FUNCTION public.synthetic_fact_check_plan_guard()`); err != nil {
				t.Fatal(err)
			}
		}
		func() {
			work, stop := context.WithTimeout(ctx, 10*time.Second)
			defer stop()
			native, err := tenantTx(work, single, f.org)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(native)
			if err = boundStorageTransaction(work, native); err != nil {
				t.Fatal(err)
			}
			if err = sharedBarrier(work, native, f.org, true); err != nil {
				t.Fatal(err)
			}
			if status, err := lockDeviceCredential(work, native, x.device, hash(x.credential)); err != nil || status != "approved" {
				t.Fatal("diagnostic lost the live credential lock", status, err)
			}
			tx := &productionPipelinePlanTx{Tx: native, mode: mode, t: t}
			work = withIngestCatalogSnapshot(work, tx)
			r := httptest.NewRequest("POST", "/v2/events", nil).WithContext(work)
			settings, err := f.a.effectiveShadow(work, tx, f.org, x.device)
			if err != nil {
				t.Fatal(err)
			}
			metadata, err := readIngestDeviceMetadata(work, tx, f.org, x.device)
			if err != nil {
				t.Fatal(err)
			}
			privacy, err := f.a.readPrivacy(work, tx, f.org)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			retention := metadata.retention(settings.Revision)
			state := ingestBatchState{org: f.org, device: x.device, deviceKind: metadata.Kind, cfg: settings,
				dlpRetention: metadata.RetentionDays, retention: retention, dlpPolicies: map[string]DLPPolicy{},
				retainedAfter: now.AddDate(0, 0, -metadata.RetentionDays), identityRetainedAfter: now.AddDate(0, 0, -privacy.Config.IdentityDays)}
			events := append([]V2Event(nil), x.events...)
			ids := make([]string, len(events))
			for n := range events {
				events[n].ID = fmt.Sprintf("e7300000-0000-4000-8000-%012d", pass*100+n)
				ids[n] = events[n].ID
				events[n].CatalogRevision = &revision
				events[n].PolicyRevision = settings.Revision
				if n < 50 {
					events[n].CorrelationID = fmt.Sprintf("synthetic-plan-correlation-%d-%d", pass, n)
					events[n].ConversationID = "synthetic-plan-thread"
				} else {
					events[n].Provider, events[n].Kind, events[n].Detector = host, "navigation", "presence"
				}
			}
			tx.facts = &state.writes
			began := time.Now()
			if err = f.a.writeIngestBatch(r, tx, &state, events); err != nil {
				t.Fatal("diagnostic pipeline failed", mode, err)
			}
			elapsed := time.Since(began)
			var actualMode string
			expectedMode := mode
			if mode == "scoped_generic" {
				expectedMode = "force_custom_plan"
			}
			if err = tx.QueryRow(work, `SHOW plan_cache_mode`).Scan(&actualMode); err != nil || actualMode != expectedMode {
				t.Fatal("diagnostic failed to select its real plan mode", actualMode, mode, err)
			}
			statement := productionPipelineReferenceSQL
			minimumCustom := 100
			if mode == "scoped_generic" {
				statement = ingestBatchWriterCallSQL
				minimumCustom = 1
			}
			var relations, generic, custom int
			if err = tx.QueryRow(work, `SELECT count(DISTINCT l.relation)::integer FROM pg_locks l
 JOIN pg_class c ON c.oid=l.relation JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE l.pid=pg_backend_pid() AND c.relkind IN ('r','p') AND n.nspname IN ('public','milvago_storage')
 AND (c.relname LIKE 'shadow_events%' OR c.relname LIKE 'shadow_content%' OR c.relname LIKE 'dlp_decisions%')`).Scan(&relations); err != nil {
				t.Fatal(err)
			}
			if err = tx.QueryRow(work, `SELECT coalesce(sum(generic_plans),0)::integer,coalesce(sum(custom_plans),0)::integer
 FROM pg_prepared_statements WHERE statement=$1`, statement).Scan(&generic, &custom); err != nil {
				t.Fatal(err)
			}
			t.Logf("pipeline_plan pass=%d mode=%s facts=100 elapsed=%s source_relations_locked=%d prepared_generic=%d prepared_custom=%d", pass, mode, elapsed, relations, generic, custom)
			var lockSummary []byte
			if err = tx.QueryRow(work, `SELECT coalesce(jsonb_agg(to_jsonb(s)),'[]'::jsonb) FROM (
 SELECT CASE WHEN c.relname LIKE 'shadow_events%' THEN 'events' WHEN c.relname LIKE 'shadow_content%' THEN 'content' ELSE 'decisions' END family,l.mode,count(DISTINCT l.relation) relations
 FROM pg_locks l JOIN pg_class c ON c.oid=l.relation JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE l.pid=pg_backend_pid() AND c.relkind IN ('r','p') AND n.nspname IN ('public','milvago_storage')
 AND (c.relname LIKE 'shadow_events%' OR c.relname LIKE 'shadow_content%' OR c.relname LIKE 'dlp_decisions%') GROUP BY 1,2 ORDER BY 1,2) s`).Scan(&lockSummary); err != nil || len(lockSummary) > 4096 {
				t.Fatal("bounded diagnostic lock summary failed", err)
			}
			t.Logf("pipeline_plan_locks mode=%s summary=%s", mode, lockSummary)
			if mode == "force_generic_plan" {
				if relations <= 32 || generic < 100 {
					t.Fatal("unsafe generic counterexample did not reproduce", relations, generic)
				}
				return // The deliberately unsafe control is rolled back, never committed.
			}
			if relations > 32 || custom < minimumCustom {
				t.Fatal("pipeline opened historical relations or did not use its selected plans", mode, relations, generic, custom)
			}
			if len(state.accepted) != 100 {
				t.Fatal("pipeline changed its acknowledgement set", len(state.accepted))
			}
			var parameterTypes []string
			if pass == 0 {
				if err = tx.QueryRow(work, `SELECT parameter_types::text[] FROM pg_prepared_statements WHERE statement=$1`, statement).Scan(&parameterTypes); err != nil || len(parameterTypes) != len(state.writes.QueuedQueries[0].Arguments) {
					t.Fatal("could not inspect exact diagnostic parameter types", err)
				}
				t.Logf("pipeline_parameter_types=%q", parameterTypes)
			}
			if err = native.Commit(work); err != nil {
				t.Fatal(err)
			}
			var facts, receipts, contents, linked int
			// The oracle has the exact injected times. Prune its own reads too;
			// an unbounded three-year count can exhaust the diagnostic's memory.
			if _, err = f.admin.Exec(work, `SET plan_cache_mode=force_custom_plan`); err != nil {
				t.Fatal(err)
			}
			if err = f.admin.QueryRow(work, `SELECT
 (SELECT count(*) FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=ANY($3::uuid[]) AND occurred_at=ANY($4::timestamptz[])),
 (SELECT count(*) FROM event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=ANY($3::uuid[])),
 (SELECT count(*) FROM shadow_content WHERE organization_id=$1 AND device_id=$2 AND event_id=ANY($3::uuid[]) AND event_occurred_at=ANY($4::timestamptz[])),
 (SELECT count(*) FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=ANY($3::uuid[]) AND occurred_at=ANY($4::timestamptz[]) AND collaborator_id IS NOT NULL)`, f.org, x.device, ids, []time.Time{events[0].OccurredAt, events[99].OccurredAt}).Scan(&facts, &receipts, &contents, &linked); err != nil || facts != 100 || receipts != 100 || contents != 50 || linked != 50 {
				t.Fatal("plan mode changed committed source, replay receipts, content or temporal identity", mode, facts, receipts, contents, linked, err)
			}
		}()
	}
}
