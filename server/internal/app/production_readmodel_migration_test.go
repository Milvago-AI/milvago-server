package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestProductionReadmodelMigrationNewAndLegacyAdoptionAreRestartable(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		name := "new"
		if legacy {
			name = "legacy"
		}
		t.Run(name, func(t *testing.T) {
			p := newProjectionFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			if legacy {
				if err := initializeRuntimeReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := p.admin.Exec(ctx, `INSERT INTO public.device_collaborators(organization_id,device_id,collaborator_id,bound_at,expires_at)
 VALUES($1,$2,$3,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '7 hours'-interval '1 second')`, p.org, p.device, p.subject); err != nil {
				t.Fatal(err)
			}
			for attempt := range 2 {
				initialize := initializeProductionReadmodels
				if attempt == 1 {
					initialize = initializeRuntimeReadmodels
				}
				if err := initialize(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
					t.Fatal("production protocol did not initialize or resume", err)
				}
				assertProductionHealthSourceIndexes(t, p)
				var valid bool
				if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.identity_binding_bootstrap WHERE organization_id=$1 AND complete)
 AND (SELECT count(*)=1 AND bool_and(subject_present AND NOT erased AND subject_id=$3::uuid) FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2)
 AND NOT has_function_privilege('milvago_projector','public.rebuild_conversation_correlations(uuid,uuid[],timestamptz[])','EXECUTE')
 AND NOT has_function_privilege('milvago_projector','public.certify_conversation_coverage(uuid)','EXECUTE')
 AND NOT has_table_privilege('milvago_runtime','public.device_collaborators','INSERT,UPDATE,DELETE')
 AND has_function_privilege('milvago_runtime','public.readmodel_projector_ready(bigint)','EXECUTE')
 AND position(E'\n ), dirty_hours AS MATERIALIZED (' IN
  (SELECT prosrc FROM pg_proc WHERE oid='public.read_presence_fragments(uuid,text,timestamptz,timestamptz)'::regprocedure))>0
 AND NOT has_function_privilege('milvago_runtime','public.read_presence_fragments(uuid,text,timestamptz,timestamptz)','EXECUTE')
 AND NOT has_function_privilege('milvago_projector','public.read_presence_fragments(uuid,text,timestamptz,timestamptz)','EXECUTE')
 AND to_regprocedure('public.read_conversation_global_bulk(uuid,uuid[],text[],text[],text[],jsonb,integer)') IS NOT NULL`, p.org, p.device, p.subject).Scan(&valid); err != nil || !valid {
					t.Fatal("production migration exposed a partial or legacy protocol", valid, err)
				}
				if attempt == 0 {
					assertProductionMigrationDelayedIngestion(t, p)
					previousFragments := strings.ReplaceAll(readmodelPresenceFragmentsSQL, "dirty_hours", "previous_dirty_hours")
					if _, err := p.admin.Exec(ctx, previousFragments); err != nil {
						t.Fatal("could not install the previous fragment definition in the fixture", err)
					}
					if _, err := p.admin.Exec(ctx, `DROP INDEX public.readmodel_conversation_global_order`); err != nil {
						t.Fatal(err)
					}
				}
			}
			c := p.a.config
			c.ProjectorRole = "milvago_projector"
			if _, err := p.admin.Exec(ctx, `DROP INDEX public.shadow_events_presence_device_time,public.shadow_events_presence_expiry,public.readmodel_conversation_global_order,
 public.detector_health_device_received,public.detector_candidate_observations_domain_received`); err != nil {
				t.Fatal(err)
			}
			db, err := openDatabase(ctx, c, 1)
			if err != nil {
				t.Fatal("full database restart did not preserve installed production protocols", err)
			}
			db.Close()
			assertProductionHealthSourceIndexes(t, p)
			assertIdentityBindingResolution(t, p, time.Now().UTC().Add(-30*time.Minute), p.subject, false, true)
		})
	}
}

func assertProductionHealthSourceIndexes(t *testing.T, p *projectionFixture) {
	t.Helper()
	var ready bool
	if err := p.admin.QueryRow(context.Background(), `SELECT count(*)=2 AND bool_and(indisvalid AND indisready)
 FROM pg_index WHERE indexrelid=ANY(ARRAY[to_regclass('public.detector_health_device_received'),
 to_regclass('public.detector_candidate_observations_domain_received')])`).Scan(&ready); err != nil || !ready {
		t.Fatal("production migration did not prepare both native health source indexes", ready, err)
	}
}

func assertProductionMigrationDelayedIngestion(t *testing.T, p *projectionFixture) {
	t.Helper()
	ctx := context.Background()
	credential := randomToken()
	if _, err := p.admin.Exec(ctx, `UPDATE public.devices SET credential_hash=$3 WHERE organization_id=$1 AND id=$2`, p.org, p.device, hash(credential)); err != nil {
		t.Fatal(err)
	}
	tx := identityBindingRuntimeTx(t, p)
	effective, err := p.a.effectiveShadow(ctx, tx, p.org, p.device)
	if err != nil {
		rollbackReadmodelWork(tx)
		t.Fatal(err)
	}
	if removed, err := closeVerifiedIdentityBinding(ctx, tx, p.org, p.device); err != nil || !removed {
		rollbackReadmodelWork(tx)
		t.Fatal("migrated binding did not close through checked runtime callback", removed, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var revision int64
	if err := p.admin.QueryRow(ctx, `SELECT max(revision) FROM public.detection_catalogs`).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	event := V2Event{ID: "a8310000-0000-4000-8000-000000000099", OccurredAt: time.Now().UTC().Add(-30 * time.Minute), Kind: "prompt", Provider: "chatgpt.com", Source: "browser", Tool: "chrome", Action: "observed", Characters: 32, Labels: []string{}, PolicyRevision: effective.Revision, CatalogRevision: &revision, Detector: "network", User: "synthetic-production-migration-account"}
	x := ingestBatchFixture{f: p.observabilityFixture, credential: credential, device: p.device, counts: &ingestQueryCounts{}}
	assertBindingIngestAck(t, x, event)
	var valid bool
	if err := p.admin.QueryRow(ctx, `SELECT collaborator_id=$4 FROM public.shadow_events
 WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND occurred_at=$5`, p.org, p.device, event.ID, p.subject, event.OccurredAt).Scan(&valid); err != nil || !valid {
		t.Fatal("migrated ingestion lost delayed identity after checked unbind", valid, err)
	}
}

func TestProductionReadmodelMigrationPreparationNeverRegrantsLegacyWorker(t *testing.T) {
	p, _ := newConversationGlobalCoverageFixture(t)
	ctx := context.Background()
	if err := prepareProductionReadmodelFoundation(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	var unsafe bool
	if err := p.admin.QueryRow(ctx, `SELECT has_function_privilege('milvago_projector','public.rebuild_conversation_correlations(uuid,uuid[],timestamptz[])','EXECUTE')
 OR has_function_privilege('milvago_projector','public.certify_conversation_coverage(uuid)','EXECUTE')`).Scan(&unsafe); err != nil || unsafe {
		t.Fatal("upgrade preparation restored obsolete worker authority", unsafe, err)
	}
}

func TestProductionReadmodelMigrationAdoptsRealFlatSourceBeforeInstallingModels(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	flattenFactStorageFixture(t, p)
	flattenHealthStorageFixture(t, p)
	capture := func() string {
		t.Helper()
		var data string
		if err := p.admin.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(e) ORDER BY device_id,id)::text FROM public.shadow_events e WHERE organization_id=$1`, p.org).Scan(&data); err != nil || data == "" {
			t.Fatal("flat-source fixture has no retained facts", err)
		}
		return data
	}
	before := capture()
	c := p.a.config
	c.ProjectorRole = "milvago_projector"
	db, err := openDatabase(ctx, c, 1)
	if err != nil {
		t.Fatal("real flat source did not cut over before model installation", err)
	}
	db.Close()
	assertProductionHealthSourceIndexes(t, p)
	if capture() != before {
		t.Fatal("first model installation changed retained source facts")
	}
	if err = initializeProductionReadmodels(ctx, p.admin, c.RuntimeRole, c.ProjectorRole); err != nil {
		t.Fatal("new native source did not adopt complete production protocol", err)
	}
	var ready bool
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT relkind='p' AND pg_get_partkeydef(oid)='RANGE (occurred_at)' FROM pg_class WHERE oid='public.shadow_events'::regclass)
 AND (SELECT count(*)=4 AND bool_and(indisvalid AND indisready) FROM pg_index WHERE indexrelid=ANY(ARRAY[
 'public.shadow_events_presence_device_time'::regclass,'public.shadow_events_presence_cover'::regclass,
 'public.shadow_events_presence_expiry'::regclass,'public.shadow_events_presence_first'::regclass]))
 AND EXISTS(SELECT 1 FROM public.identity_binding_bootstrap WHERE organization_id=$1 AND complete)`, p.org).Scan(&ready); err != nil || !ready {
		t.Fatal("flat upgrade did not complete native source indexes and guarded adoption", ready, err)
	}
}

func TestProductionReadmodelMigrationRejectsAlreadyEnabledUnsupportedFamily(t *testing.T) {
	p, _ := newConversationGlobalCoverageFixture(t)
	ctx := context.Background()
	if err := publishProductionReadmodelProtocol(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err == nil || !strings.Contains(err.Error(), "production source family") {
		t.Fatal("installed global module allowed a family without its production consumer", err)
	}
}

func TestProductionReadmodelMigrationValidatesPrincipalsAndCancellation(t *testing.T) {
	for _, roles := range [][2]string{{"", "milvago_projector"}, {"milvago_runtime", ""}, {"same", "same"}} {
		if err := initializeProductionReadmodels(context.Background(), nil, roles[0], roles[1]); err == nil {
			t.Fatal("invalid principals reached the database")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitProductionReadmodelRetry(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("migration retry ignored cancellation", err)
	}
}

func TestProductionReadmodelMigrationLateFailureRollsBackProtocolAndResumesPreparedIndexes(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	// An incompatible preexisting private object must refuse final publication,
	// after the expensive indexes have already committed online.
	if _, err := p.admin.Exec(ctx, `CREATE TABLE public.identity_binding_bootstrap(organization_id uuid PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	err := initializeProductionReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector")
	if err == nil || !strings.Contains(err.Error(), "publish binding bootstrap") {
		t.Fatal("malformed late dependency did not refuse atomic publication", err)
	}
	var valid bool
	if err = p.admin.QueryRow(ctx, `SELECT to_regclass('public.readmodel_conversation_global') IS NULL
 AND to_regclass('public.identity_binding_windows') IS NULL
 AND to_regprocedure('public.record_identity_binding(uuid,uuid,uuid,integer)') IS NULL
 AND has_function_privilege('milvago_projector','public.rebuild_conversation_correlations(uuid,uuid[],timestamptz[])','EXECUTE')
 AND EXISTS(SELECT 1 FROM pg_index WHERE indexrelid='public.readmodel_work_conversation_device'::regclass AND indisvalid)
 AND EXISTS(SELECT 1 FROM pg_index WHERE indexrelid='public.shadow_events_erasure'::regclass AND indisvalid)`).Scan(&valid); err != nil || !valid {
		t.Fatal("failed publication exposed mixed protocols or lost prepared indexes", valid, err)
	}
	if _, err = p.admin.Exec(ctx, `DROP TABLE public.identity_binding_bootstrap`); err != nil {
		t.Fatal(err)
	}
	if err = initializeProductionReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("repaired dependency did not resume prepared migration", err)
	}
}

func TestProductionReadmodelMigrationRunningWorkerAdoptsCommittedGlobalProtocol(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if err := initializeRuntimeReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-online-migration", "")
	connection, err := url.Parse(p.admin.Config().ConnConfig.ConnString())
	if err != nil {
		t.Fatal(err)
	}
	connection.User = url.UserPassword("milvago_projector", "fixture-projector")
	c := Config{Role: RoleProjector, DatabaseURL: connection.String(), ProjectorRole: "milvago_projector", ProjectorConnections: 2}
	done := make(chan error, 1)
	go func() { done <- RunReadmodelProjector(ctx, c, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error("rolling worker did not stop cleanly", err)
			}
		case <-time.After(6 * time.Second):
			t.Error("rolling worker did not join its tasks")
		}
	}()
	wait := func(stage, query string) {
		t.Helper()
		for {
			var ready bool
			if err := p.admin.QueryRow(ctx, query, p.org).Scan(&ready); err != nil {
				t.Fatal(err)
			}
			if ready {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatal("running worker did not advance its migration phase", stage)
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	wait("legacy publication", `SELECT EXISTS(SELECT 1 FROM public.readmodel_conversation_starts WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_work WHERE organization_id=$1 AND dirty_models<>0)`)
	if err = initializeProductionReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("live worker prevented bounded protocol publication", err)
	}
	seedConversationWorkerSource(t, p, at.Add(time.Hour+time.Minute), 2, "synthetic-online-migration", "synthetic-online-thread")
	wait("global publication and certification", `SELECT EXISTS(SELECT 1 FROM public.readmodel_conversation_global_coverage WHERE organization_id=$1 AND enumeration='device_hours_v3')
 AND EXISTS(SELECT 1 FROM public.readmodel_conversation_global WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_work WHERE organization_id=$1 AND dirty_models<>0)`)
	assertConversationWorkerSource(t, p)
}

func TestProductionReadmodelMigrationBaseRefreshCannotCommitLegacyAuthority(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := initializeProductionReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	for _, configured := range []bool{false, true} {
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		c := p.a.config
		if configured {
			c.ProjectorRole = "milvago_projector"
		}
		err = applyFinalDatabaseGrants(ctx, tx, c)
		if !configured {
			rollbackReadmodelWork(tx)
			if err == nil {
				t.Fatal("base migration accepted missing installed protocol principals")
			}
			continue
		}
		if err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal("base grants could not restore installed protocol atomically", err)
		}
		var safe bool
		err = tx.QueryRow(ctx, `SELECT NOT has_table_privilege('milvago_runtime','public.device_collaborators','INSERT,UPDATE,DELETE')
 AND NOT has_table_privilege('milvago_runtime','public.collaborators','DELETE')
 AND NOT has_function_privilege('milvago_projector','public.rebuild_conversation_correlations(uuid,uuid[],timestamptz[])','EXECUTE')
 AND NOT has_function_privilege('milvago_projector','public.certify_conversation_coverage(uuid)','EXECUTE')
 AND EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname='public' AND p.proname='ingest_pipeline_fact' AND position('try_conversation_global_ingest_scope' IN p.prosrc)>0
 AND position('resolve_identity_binding' IN p.prosrc)>0)`).Scan(&safe)
		rollbackReadmodelWork(tx)
		if err != nil || !safe {
			t.Fatal("base refresh exposed obsolete runtime or publisher authority", safe, err)
		}
	}
}

func TestProductionPresencePublisherUpgrade(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	runtimeRole := p.a.config.RuntimeRole
	const projector = "milvago_projector"
	if err := initializeProductionReadmodels(ctx, p.admin, runtimeRole, projector); err != nil {
		t.Fatal(err)
	}

	// Install the previous queue gate while keeping the rest of the owner
	// function, its OID, and the fixture's restricted privileges unchanged.
	const start = "CREATE OR REPLACE FUNCTION public.rebuild_presence_platform_snapshot("
	_, after, ok := strings.Cut(strings.ReplaceAll(readmodelSnapshotSQL, "\r\n", "\n"), start)
	pre, tail, gate := strings.Cut(after, " -- Keep both checks in one statement snapshot.")
	_, tail, next := strings.Cut(tail, " -- Source FK locks precede the root header,")
	post, _, end := strings.Cut(tail, "END $publish$;")
	if !ok || !gate || !next || !end {
		t.Fatal("snapshot migration fixture no longer matches embedded definition")
	}
	old := start + pre + ` IF (SELECT count(*) FROM (SELECT 1 FROM public.readmodel_work w
  WHERE w.organization_id=tenant AND w.family='shadow' LIMIT 5001) pending)>5000
  AND NOT EXISTS(SELECT 1 FROM public.readmodel_presence_snapshots s WHERE s.organization_id=tenant
   AND isfinite(s.as_of) AND s.published_once) THEN RETURN false; END IF;
 -- Source FK locks precede the root header,` + post + "END $publish$;"
	if _, err := p.admin.Exec(ctx, old); err != nil {
		t.Fatal(err)
	}
	const inspect = `SELECT p.oid,p.proacl::text,position('IF (CASE WHEN EXISTS' in p.prosrc)>0,
  NOT has_function_privilege($1,p.oid,'EXECUTE') AND has_function_privilege($2,p.oid,'EXECUTE')
  FROM pg_catalog.pg_proc p WHERE oid='public.rebuild_presence_platform_snapshot(uuid,integer)'::regprocedure`
	var original uint32
	var grants string
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			if err := initializeRuntimeReadmodels(ctx, p.admin, runtimeRole, projector); err != nil {
				t.Fatal("publisher upgrade failed", err)
			}
		}
		var oid uint32
		var acl string
		var updated, restricted bool
		if err := p.admin.QueryRow(ctx, inspect, runtimeRole, projector).Scan(&oid, &acl, &updated, &restricted); err != nil || updated != (attempt > 0) || !restricted {
			t.Fatal("unexpected publisher version or authority", attempt, err)
		}
		if attempt == 0 {
			original, grants = oid, acl
		} else if original != oid || grants != acl {
			t.Fatal("publisher identity or permissions changed")
		}
	}
}

func TestProductionPresencePublisherRejectsExposedFunction(t *testing.T) {
	p, _, _ := newPresenceSnapshotFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, change := range []string{
		`GRANT EXECUTE ON FUNCTION public.rebuild_presence_platform_snapshot(uuid,integer) TO milvago_runtime`,
		`GRANT EXECUTE ON FUNCTION public.rebuild_presence_platform_snapshot(uuid,integer) TO milvago_projector WITH GRANT OPTION`,
		`REVOKE EXECUTE ON FUNCTION public.rebuild_presence_platform_snapshot(uuid,integer) FROM milvago_projector`,
		`ALTER FUNCTION public.rebuild_presence_platform_snapshot(uuid,integer) SECURITY INVOKER`,
	} {
		func() {
			tx, err := p.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			if _, err = tx.Exec(ctx, change); err != nil {
				t.Fatal(err)
			}
			if err = refreshPresenceSnapshotPublisher(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil || err.Error() != "presence snapshot publisher authority is invalid" {
				t.Fatal("unsafe publisher authority was not rejected", err)
			}
		}()
	}
}
