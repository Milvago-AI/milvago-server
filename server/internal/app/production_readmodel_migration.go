package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Explicit until the remaining erasure, restore-authority and installer
// protocols are delivered. Preparation commits bounded online index batches;
// source fencing, private readers and restricted publishers activate together.
func initializeProductionReadmodels(ctx context.Context, pool *pgxpool.Pool, runtimeRole, projectorRole string) error {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid production readmodel principals")
	}
	if err := prepareProductionReadmodelSourceIndexes(ctx, pool); err != nil {
		return err
	}
	if err := prepareProductionHealthSourceIndexes(ctx, pool); err != nil {
		return err
	}
	if err := prepareProductionLegacyOverviewIndex(ctx, pool); err != nil {
		return err
	}
	if err := prepareProductionReadmodelFoundation(ctx, pool, runtimeRole, projectorRole); err != nil {
		return err
	}
	if err := prepareProductionReadmodelIndexes(ctx, pool); err != nil {
		return err
	}
	if err := prepareExistingHealthProviderIndexes(ctx, pool); err != nil {
		return err
	}
	if err := publishProductionReadmodelProtocol(ctx, pool, runtimeRole, projectorRole); err != nil {
		return err
	}
	return resumeProductionIdentityBootstrap(ctx, pool)
}

func prepareProductionReadmodelSourceIndexes(ctx context.Context, pool *pgxpool.Pool) error {
	for _, profile := range []string{"presence_device", "presence_cover", "presence_expiry", "presence_first", "attachment_text", "conversation_context", "conversation_device_time", "shadow_overview", "content_envelope"} {
		if profile == "content_envelope" {
			var native bool
			if err := pool.QueryRow(ctx, `SELECT coalesce((SELECT relkind='p' AND pg_get_partkeydef(oid)='RANGE (event_occurred_at)' FROM pg_class WHERE oid=to_regclass('public.shadow_content')),false)`).Scan(&native); err != nil {
				return err
			}
			if !native {
				continue
			}
		}
		if err := finishProductionReadmodelIndex(ctx, pool, func(ctx context.Context, pool *pgxpool.Pool) (conversationIndexPass, error) {
			return prepareProductionReadmodelSourceIndexBatch(ctx, pool, profile)
		}); err != nil {
			return fmt.Errorf("prepare %s: %w", profile, err)
		}
	}
	return nil
}

// The health pair cuts over independently from shadow_events. Call this only
// after resumeHealthStorageGroup, never from the shadow-only base preflight.
func prepareProductionHealthSourceIndexes(ctx context.Context, pool *pgxpool.Pool) error {
	for _, profile := range []string{"health_device", "health_domain", "health_candidate_report", "health_provider_source", "health_history"} {
		if err := finishProductionReadmodelIndex(ctx, pool, func(ctx context.Context, pool *pgxpool.Pool) (conversationIndexPass, error) {
			return prepareProductionReadmodelSourceIndexBatch(ctx, pool, profile)
		}); err != nil {
			return fmt.Errorf("prepare %s: %w", profile, err)
		}
	}
	return nil
}

func prepareProductionReadmodelIndexes(ctx context.Context, pool *pgxpool.Pool) error {
	for _, profile := range []string{"conversation", "erasure", "conversation_age", "conversation_day", "starts_minimum", "starts_retirement", "correlations_retirement"} {
		if err := finishProductionReadmodelIndex(ctx, pool, func(ctx context.Context, pool *pgxpool.Pool) (conversationIndexPass, error) {
			return prepareReadmodelWorkIndexBatch(ctx, pool, profile)
		}); err != nil {
			return fmt.Errorf("prepare %s: %w", profile, err)
		}
	}
	for _, prepare := range []func(context.Context, *pgxpool.Pool) (conversationIndexPass, error){
		func(ctx context.Context, pool *pgxpool.Pool) (conversationIndexPass, error) {
			return prepareProductionReadmodelSourceIndexBatch(ctx, pool, "erasure")
		}, prepareIdentitySubjectViewIndexBatch,
	} {
		if err := finishProductionReadmodelIndex(ctx, pool, prepare); err != nil {
			return err
		}
	}
	// Empty unpublished global tables can get ordinary indexes atomically.
	// Existing global tables, including a partial previous installation, cannot.
	for _, profile := range []string{"raw_members", "global_order", "raw_stage_members", "global_stage_order", "raw_cleanup", "global_cleanup", "discovery_current_due", "discovery_current_expiry", "discovery_current_application", "content_expiry"} {
		spec, err := readmodelWorkIndexDefinition(profile)
		if err != nil {
			return err
		}
		var exists bool
		if err = pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, "public."+spec.table).Scan(&exists); err != nil {
			return err
		}
		if exists {
			if err = finishProductionReadmodelIndex(ctx, pool, func(ctx context.Context, pool *pgxpool.Pool) (conversationIndexPass, error) {
				return prepareReadmodelWorkIndexBatch(ctx, pool, profile)
			}); err != nil {
				return fmt.Errorf("prepare %s: %w", profile, err)
			}
		}
	}
	var bindings bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('public.identity_binding_windows') IS NOT NULL`).Scan(&bindings); err != nil {
		return err
	}
	if bindings {
		if err := finishProductionReadmodelIndex(ctx, pool, prepareIdentityBindingUntilIndexBatch); err != nil {
			return err
		}
	}
	return nil
}

// Preflight an existing native installation before base DDL can rebuild a
// missing live index in an ordinary CREATE INDEX or refresh old authority.
func prepareExistingProductionReadmodels(ctx context.Context, pool *pgxpool.Pool, projectorRole string) error {
	var native, global bool
	if err := pool.QueryRow(ctx, `SELECT coalesce((SELECT relkind='p' AND pg_get_partkeydef(oid)='RANGE (occurred_at)'
 FROM pg_class WHERE oid=to_regclass('public.shadow_events')),false),to_regclass('public.readmodel_conversation_global') IS NOT NULL`).Scan(&native, &global); err != nil {
		return err
	}
	if global && projectorRole == "" {
		return errors.New("installed global readmodels require their configured projector")
	}
	if !native || projectorRole == "" {
		return nil
	}
	if err := prepareProductionReadmodelSourceIndexes(ctx, pool); err != nil {
		return err
	}
	if global {
		if err := prepareProductionLegacyOverviewIndex(ctx, pool); err != nil {
			return err
		}
		return prepareProductionReadmodelIndexes(ctx, pool)
	}
	return nil
}

func prepareProductionReadmodelFoundation(ctx context.Context, pool *pgxpool.Pool, runtimeRole, projectorRole string) error {
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	var installed bool
	if err = tx.QueryRow(ctx, `SELECT to_regclass('public.readmodel_conversation_global') IS NOT NULL`).Scan(&installed); err != nil {
		return err
	}
	// Reinitializing the legacy publisher here would commit old grants and
	// producers while the global worker is already running on an upgrade retry.
	if !installed {
		if err = initializeLegacyRuntimeReadmodels(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func finishProductionReadmodelIndex(ctx context.Context, pool *pgxpool.Pool, prepare func(context.Context, *pgxpool.Pool) (conversationIndexPass, error)) error {
	for {
		pass, err := prepare(ctx, pool)
		if err != nil {
			return err
		}
		if pass.Ready {
			return nil
		}
		if pass.Waiting {
			if err := waitProductionReadmodelRetry(ctx); err != nil {
				return err
			}
		}
	}
}

func publishProductionReadmodelProtocol(ctx context.Context, pool *pgxpool.Pool, runtimeRole, projectorRole string) error {
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	if err = publishProductionReadmodelProtocolTx(ctx, tx, runtimeRole, projectorRole); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func publishProductionReadmodelProtocolTx(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	health, err := healthAggregateCatalogReady(ctx, tx)
	if err != nil {
		return err
	}
	legacy, err := legacyOverviewInstalled(ctx, tx)
	if err != nil {
		return err
	}
	content, err := contentEnvelopeInstalled(ctx, tx)
	if err != nil {
		return err
	}
	var sources bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_trigger t
 WHERE t.tgrelid='public.shadow_events'::regclass AND t.tgname='queue_readmodel_change' AND NOT t.tgisinternal
 AND t.tgenabled='O' AND t.tgtype=29 AND t.tgnargs=1 AND t.tgfoid='public.queue_readmodel_change()'::regprocedure
 AND t.tgargs=convert_to('shadow','UTF8')||decode('00','hex'))
 AND NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgname IN('queue_readmodel_change','health_projection_hour_fence','health_projection_report_queue') AND NOT t.tgisinternal
 AND t.tgrelid=ANY(ARRAY['public.events'::regclass,'public.discovery_events'::regclass,
 'public.dlp_decisions'::regclass,'public.shadow_content'::regclass,'public.audit'::regclass]) AND (t.tgrelid<>'public.events'::regclass OR NOT $2::boolean) AND (t.tgrelid<>'public.shadow_content'::regclass OR NOT $3::boolean))
 AND ($1::boolean OR NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid='public.detector_health'::regclass
	AND t.tgname IN('queue_readmodel_change','health_projection_hour_fence','health_projection_report_queue') AND NOT t.tgisinternal))`, health, legacy, content).Scan(&sources); err != nil {
		return err
	}
	if !sources {
		return errors.New("production source family requires its delivered consumer")
	}
	if err := refreshPresenceSnapshotPublisher(ctx, tx, runtimeRole, projectorRole); err != nil {
		return fmt.Errorf("publish presence snapshot: %w", err)
	}
	if err := initializeBoundedReadMigration(ctx, tx, readmodelPresenceFragmentsSQL); err != nil {
		return fmt.Errorf("publish presence fragments: %w", err)
	}
	for _, step := range []struct {
		name       string
		initialize func(context.Context, pgx.Tx, string, string) error
	}{
		{"global storage", initializeConversationGlobalStorage},
		{"retirement", initializeConversationGlobalRetirement},
		{"read entries", initializeConversationGlobalReadEntry},
		{"erasure jobs", initializeConversationErasureJobs},
		{"binding protocol", initializeIdentityBindingProtocol},
		{"binding-aware ingestion", initializeConversationGlobalIngest},
		{"erasure API", initializeIdentityErasureAPI},
		{"auxiliary erasure", initializeIdentityErasureAuxiliary},
		{"identity floors", initializeIdentityReadFloors},
		{"edition floors", initializeEditionIdentityReadFloors},
		{"binding bootstrap", initializeIdentityBindingBootstrap},
		{"identity maintenance scan", initializeIdentityMaintenanceScan},
		{"legacy overview", initializeLegacyOverview},
		{"shadow overview", initializeShadowOverview},
		{"current discovery", initializeDiscoveryCurrent},
		{"content envelope", initializeContentEnvelope},
	} {
		if err := step.initialize(ctx, tx, runtimeRole, projectorRole); err != nil {
			return fmt.Errorf("publish %s: %w", step.name, err)
		}
	}
	if health {
		if err := initializeReadmodelHealthAggregate(ctx, tx, runtimeRole, projectorRole); err != nil {
			return fmt.Errorf("restore health aggregate protocol: %w", err)
		}
	}
	_, err = tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.readmodel_projector_ready(bigint) TO `+pgx.Identifier{runtimeRole}.Sanitize())
	return err
}

// Base migrations refresh old grants and ingest entries. An installed global
// protocol must be restored in that SAME transaction, before any old authority
// can become visible to a live API between migration phases.
func restoreInstalledProductionReadmodels(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	var installed bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.readmodel_conversation_global') IS NOT NULL`).Scan(&installed); err != nil {
		return err
	}
	if !installed {
		return nil
	}
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("installed global readmodels require their configured principals")
	}
	if err := boundStorageTransaction(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(726403212)`); err != nil {
		return err
	}
	return publishProductionReadmodelProtocolTx(ctx, tx, runtimeRole, projectorRole)
}

func resumeProductionIdentityBootstrap(ctx context.Context, pool *pgxpool.Pool) error {
	after := ""
	for {
		query := `SELECT id::text FROM public.organizations ORDER BY id LIMIT 128`
		args := []any{}
		if after != "" {
			query = `SELECT id::text FROM public.organizations WHERE id>$1::uuid ORDER BY id LIMIT 128`
			args = append(args, after)
		}
		rows, err := pool.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		organizations, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if len(organizations) == 0 {
			return nil
		}
		for _, org := range organizations {
			for {
				pass, err := bootstrapIdentityBindingBatch(ctx, pool, org, 500)
				if err != nil {
					return err
				}
				if pass.Complete {
					break
				}
				if pass.Waiting {
					if err := waitProductionReadmodelRetry(ctx); err != nil {
						return err
					}
				}
			}
		}
		after = organizations[len(organizations)-1]
	}
}

func waitProductionReadmodelRetry(ctx context.Context) error {
	timer := time.NewTimer(100 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// The installed global protocol skips legacy initialization. Replace only
// the private publisher before the identity floor verifies its exact body.
// Replaying all snapshot DDL here would also reset grants and touch storage.
func refreshPresenceSnapshotPublisher(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	const start = "CREATE OR REPLACE FUNCTION public.rebuild_presence_platform_snapshot("
	const end = "END $publish$;"
	if strings.Count(readmodelSnapshotSQL, start) != 1 || strings.Count(readmodelSnapshotSQL, end) != 1 {
		return errors.New("ambiguous presence publisher definition")
	}
	_, ddl, _ := strings.Cut(readmodelSnapshotSQL, start)
	body, _, ok := strings.Cut(ddl, end)
	if !ok {
		return errors.New("incomplete presence publisher definition")
	}
	// CREATE OR REPLACE preserves the owner and ACL. Reject a missing or
	// exposed definer instead of creating one with default execution rights.
	var private bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_roles worker ON worker.rolname=$2 WHERE p.oid=to_regprocedure('public.rebuild_presence_platform_snapshot(uuid,integer)')
 AND p.proowner=current_user::regrole AND p.prosecdef AND p.prokind='f'
 AND NOT has_function_privilege($1::name,p.oid,'EXECUTE')
 AND has_function_privilege(worker.oid,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
  WHERE a.grantee<>p.proowner AND (a.grantee<>worker.oid OR a.is_grantable)))`, runtimeRole, projectorRole).Scan(&private); err != nil {
		return err
	}
	if !private {
		return errors.New("presence snapshot publisher authority is invalid")
	}
	return initializeBoundedReadMigration(ctx, tx, start+body+end)
}
