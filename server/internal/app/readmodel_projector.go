package app

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

//go:embed readmodel_locks.sql
var readmodelLocksSQL string

// The role is provisioned by the database administrator, never by the migration
// login. It has no source mutation, content/identity column or schema authority.
func initializeReadmodelProjector(ctx context.Context, tx pgx.Tx, role string) error {
	return initializeReadmodelProjectorMode(ctx, tx, role, false)
}

func initializeReadmodelProjectorMode(ctx context.Context, tx pgx.Tx, role string, globalConversations bool) error {
	var safe bool
	if err := tx.QueryRow(ctx, `SELECT NOT (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
 AND rolconnlimit BETWEEN 2 AND 4 AND NOT EXISTS(SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
 AND NOT pg_has_role(oid,(SELECT relowner FROM pg_class WHERE oid='public.shadow_events'::regclass),'MEMBER')
 FROM pg_roles WHERE rolname=$1`, role).Scan(&safe); err != nil {
		return err
	} else if !safe {
		return errors.New("projection principal must be independent from the source owner")
	}
	workerProof, err := recoveryWorkerProofInstalled(ctx, tx, role)
	if err != nil {
		return err
	}
	quoted := pgx.Identifier{role}.Sanitize()
	health, err := healthAggregateCatalogReady(ctx, tx)
	if err != nil {
		return err
	}
	legacy, err := legacyOverviewInstalled(ctx, tx)
	if err != nil {
		return err
	}
	shadow, err := shadowOverviewInstalled(ctx, tx)
	if err != nil {
		return err
	}
	discovery, err := discoveryCurrentInstalled(ctx, tx)
	if err != nil {
		return err
	}
	content, err := contentEnvelopeInstalled(ctx, tx)
	if err != nil {
		return err
	}
	globalReady := ""
	if globalConversations {
		globalReady = ` AND to_regclass('public.readmodel_conversation_raw') IS NOT NULL
 AND to_regclass('public.readmodel_conversation_global') IS NOT NULL
 AND to_regclass('public.readmodel_conversation_raw_stage') IS NOT NULL
 AND to_regclass('public.readmodel_conversation_global_stage') IS NOT NULL
 AND to_regclass('public.readmodel_conversation_global_epoch') IS NOT NULL
 AND to_regclass('public.readmodel_conversation_global_coverage') IS NOT NULL
 AND to_regclass('public.readmodel_conversation_global_bootstrap') IS NOT NULL
 AND to_regclass('public.conversation_global_retirement_intent') IS NOT NULL
 AND to_regprocedure('public.publish_conversation_global_hours(uuid,uuid[],timestamptz[])') IS NOT NULL
 AND EXISTS(SELECT 1 FROM pg_index WHERE indexrelid=to_regclass('public.readmodel_conversation_raw_cleanup') AND indisvalid AND indisready)
 AND EXISTS(SELECT 1 FROM pg_index WHERE indexrelid=to_regclass('public.readmodel_conversation_global_cleanup') AND indisvalid AND indisready)
 AND EXISTS(SELECT 1 FROM pg_index WHERE indexrelid=to_regclass('public.readmodel_work_conversation_age') AND indisvalid AND indisready)`
	}
	if health {
		globalReady += ` AND (` + healthAggregateCatalogReadySQL + `)`
	}
	if legacy {
		globalReady += ` AND (SELECT ready FROM (` + legacyOverviewCatalogSQL + `) protocol(installed,ready))`
	}
	if shadow {
		globalReady += ` AND (SELECT ready FROM (` + shadowOverviewCatalogSQL + `) protocol(installed,ready))`
	}
	if discovery {
		globalReady += ` AND (SELECT ready FROM (` + discoveryCurrentCatalogSQL + `) protocol(installed,ready))`
	}
	if content {
		globalReady += ` AND (SELECT ready FROM (` + contentEnvelopeCatalogSQL + `) protocol(installed,ready))`
	}
	if err := validatePresenceHistory(ctx, tx, role); err != nil {
		return err
	}
	if err := revokeLegacyReadmodelReadiness(ctx, tx, quoted); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf(`CREATE OR REPLACE FUNCTION public.readmodel_projector_ready(expected bigint) RETURNS boolean
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
 SELECT expected=%d AND EXISTS(SELECT 1 FROM public.schema_migrations WHERE version=expected)
 AND to_regclass('public.readmodel_work') IS NOT NULL AND to_regclass('public.readmodel_presence_buckets') IS NOT NULL
 AND to_regclass('public.readmodel_presence_hours') IS NOT NULL AND to_regclass('public.readmodel_backfills') IS NOT NULL
 AND to_regclass('public.readmodel_presence_day_buckets') IS NOT NULL AND to_regclass('public.readmodel_presence_days') IS NOT NULL
 AND to_regclass('public.readmodel_presence_account_buckets') IS NOT NULL AND to_regclass('public.readmodel_presence_account_hours') IS NOT NULL
 AND to_regclass('public.readmodel_presence_account_day_buckets') IS NOT NULL AND to_regclass('public.readmodel_presence_account_days') IS NOT NULL
 AND to_regclass('public.readmodel_presence_snapshots') IS NOT NULL
 AND to_regclass('public.readmodel_presence_snapshot_rows') IS NOT NULL
 AND to_regclass('public.readmodel_presence_history_keys') IS NOT NULL
 AND to_regprocedure('public.bump_presence_history(uuid)') IS NOT NULL
 AND (SELECT count(*)=4 AND bool_and(c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity AND c.relowner=current_user::regrole)
  FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'
  AND c.relname IN ('readmodel_presence_history_epochs','readmodel_presence_history','readmodel_presence_history_rows','readmodel_presence_history_keys'))
 AND to_regclass('public.readmodel_conversation_correlations') IS NOT NULL
 AND to_regclass('public.readmodel_conversation_coverage') IS NOT NULL
 AND to_regprocedure('public.read_conversation_chronology(uuid,uuid,text,text,text,text[])') IS NOT NULL
 AND to_regprocedure('public.read_conversation_chronology_members(uuid,uuid,text,text,text,text[])') IS NOT NULL
 AND to_regprocedure('public.conversation_chronology_ready(uuid,uuid,text,text,text)') IS NOT NULL
 AND to_regprocedure('public.read_conversation_correlation_bulk(uuid,uuid[],text[],text[],text[],text[])') IS NOT NULL
 AND to_regprocedure('public.conversation_projection_scopes(uuid,uuid[],text[],text[],text[])') IS NOT NULL
 AND to_regprocedure('public.read_conversation_chronology_bulk(uuid,uuid[],text[],text[],text[],jsonb)') IS NOT NULL
 AND to_regprocedure('public.read_conversation_chronology_bulk_members(uuid,uuid[],text[],text[],text[],jsonb)') IS NOT NULL
 AND to_regprocedure('public.conversation_chronology_bulk_map(uuid,uuid[],text[],text[],text[],jsonb,boolean)') IS NOT NULL
 AND to_regprocedure('public.conversation_chronology_bulk_map_mode(uuid,uuid[],text[],text[],text[],jsonb,integer)') IS NOT NULL
 AND to_regprocedure('public.read_conversation_chronology_bulk_projection(uuid,uuid[],text[],text[],text[],jsonb)') IS NOT NULL
 AND (SELECT count(*)=2 AND bool_and(c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity AND c.relowner=current_user::regrole)
  FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'
  AND c.relname IN ('readmodel_conversation_starts','readmodel_chronology_coverage'))
 AND EXISTS(SELECT 1 FROM pg_index WHERE indexrelid=to_regclass('public.readmodel_conversation_starts_scope') AND indisvalid AND indisready)
 AND to_regclass('public.readmodel_conversation_routes') IS NOT NULL AND to_regclass('public.readmodel_conversation_route_hours') IS NOT NULL AND to_regclass('public.readmodel_conversation_routes_coverage') IS NOT NULL
 AND EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('public.readmodel_work')
  AND attname='dirty_models' AND atttypid='smallint'::regtype AND attnotnull AND NOT attisdropped)
 AND EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('public.readmodel_presence_snapshots')
  AND attname='published_once' AND atttypid='boolean'::regtype AND attnotnull AND NOT attisdropped)
 AND EXISTS(SELECT 1 FROM pg_index WHERE indexrelid=to_regclass('public.readmodel_conversation_correlations_minimum') AND indisvalid AND indisready)
 AND EXISTS(SELECT 1 FROM pg_index WHERE indexrelid=to_regclass('public.shadow_events_presence_device_time') AND indisvalid AND indisready)
 AND EXISTS(SELECT 1 FROM pg_index WHERE indexrelid=to_regclass('public.shadow_events_presence_expiry') AND indisvalid AND indisready)
 AND EXISTS(SELECT 1 FROM pg_index WHERE indexrelid=to_regclass('public.shadow_events_presence_first') AND indisvalid AND indisready)
 AND EXISTS(SELECT 1 FROM pg_index WHERE indexrelid=to_regclass('public.readmodel_presence_account_day_buckets_window') AND indisvalid AND indisready)
 AND EXISTS(SELECT 1 FROM pg_index WHERE indexrelid=to_regclass('public.readmodel_presence_account_days_window') AND indisvalid AND indisready)
 %s
 $ready$; REVOKE ALL ON FUNCTION public.readmodel_projector_ready(bigint) FROM PUBLIC;
 GRANT EXECUTE ON FUNCTION public.readmodel_projector_ready(bigint) TO %s`, runtimeSchemaVersion, globalReady, quoted)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `GRANT USAGE ON SCHEMA public TO `+quoted+`;
 GRANT SELECT(id,parent_id) ON public.organizations TO `+quoted+`;
 GRANT SELECT(organization_id,id) ON public.devices TO `+quoted+`;
 GRANT SELECT(organization_id,retention_days) ON public.settings TO `+quoted+`;
 GRANT SELECT(organization_id,device_id,id,occurred_at,detector,provider,action) ON public.shadow_events TO `+quoted+`;
 GRANT SELECT,INSERT,UPDATE,DELETE ON public.readmodel_work,public.readmodel_presence_buckets,public.readmodel_presence_hours,public.readmodel_presence_day_buckets,public.readmodel_presence_days,public.readmodel_backfills TO `+quoted+`;
 GRANT EXECUTE ON FUNCTION public.readmodel_lock_parents(uuid),public.readmodel_lock_devices(uuid,uuid[],boolean),public.readmodel_privacy_level(uuid),
 public.rebuild_presence_account_hours(uuid,uuid[],timestamptz[],integer),public.rebuild_presence_account_days(uuid,uuid[],timestamptz,integer),public.readmodel_account_refresh_keys(uuid,integer,integer),
 public.rebuild_presence_platform_snapshot(uuid,integer),public.bump_presence_history(uuid),public.purge_presence_history(uuid,integer) TO `+quoted); err != nil {
		return err
	}
	// Reject inherited privileges too; revoking a direct grant cannot remove them.
	if err := tx.QueryRow(ctx, `SELECT NOT has_schema_privilege($1,'public','CREATE')
 AND NOT has_function_privilege($1,'public.read_presence_fragments(uuid,text,timestamptz,timestamptz)','EXECUTE')
 AND NOT has_function_privilege($1,'public.read_presence_platform_state(uuid,timestamptz,timestamptz,integer,integer,text[])','EXECUTE')
 AND NOT has_function_privilege($1,'public.presence_snapshot_expiry(uuid,timestamptz,timestamptz,pg_snapshot)','EXECUTE')
 AND NOT has_function_privilege($1,'public.presence_snapshot_first(uuid,text,timestamptz,timestamptz,pg_snapshot)','EXECUTE')
 AND NOT has_function_privilege($1,'public.read_current_presence_platform_rows(uuid,integer,integer,text[],boolean)','EXECUTE')
 AND NOT has_schema_privilege($1,'milvago_storage','USAGE')
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname='public' AND p.proname IN ('conversation_chronology_map','conversation_projection_scopes','conversation_chronology_bulk_map','conversation_chronology_bulk_map_mode')
  AND has_function_privilege($1,p.oid,'EXECUTE'))
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname IN ('public','milvago_storage') AND c.relkind IN ('r','p','v','m')
  AND c.relname NOT IN ('readmodel_work','readmodel_presence_buckets','readmodel_presence_hours','readmodel_presence_day_buckets','readmodel_presence_days','readmodel_backfills','readmodel_shadow_overview_work','readmodel_discovery_current_work')
  AND (has_table_privilege($1,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
   OR has_any_column_privilege($1,c.oid,'INSERT,UPDATE,REFERENCES')))
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname IN ('public','milvago_storage') AND c.relkind IN ('r','p','v','m')
  AND c.relname NOT IN ('organizations','devices','settings','shadow_events','readmodel_work','readmodel_presence_buckets','readmodel_presence_hours','readmodel_presence_day_buckets','readmodel_presence_days','readmodel_backfills','readmodel_shadow_overview_work','readmodel_discovery_current_work')
  AND (NOT $2::boolean OR c.relname<>'conversation_global_retirement_intent' OR n.nspname<>'public')
  AND has_any_column_privilege($1,c.oid,'SELECT'))
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname='public' AND p.prosecdef AND p.oid NOT IN ('public.readmodel_lock_parents(uuid)'::regprocedure,'public.readmodel_lock_devices(uuid,uuid[],boolean)'::regprocedure,'public.readmodel_privacy_level(uuid)'::regprocedure,'public.readmodel_projector_ready(bigint)'::regprocedure,
   'public.rebuild_presence_account_hours(uuid,uuid[],timestamptz[],integer)'::regprocedure,'public.rebuild_presence_account_days(uuid,uuid[],timestamptz,integer)'::regprocedure,'public.readmodel_account_refresh_keys(uuid,integer,integer)'::regprocedure,
   'public.rebuild_presence_platform_snapshot(uuid,integer)'::regprocedure,'public.bump_presence_history(uuid)'::regprocedure,'public.purge_presence_history(uuid,integer)'::regprocedure)
  AND p.oid IS DISTINCT FROM to_regprocedure('public.rebuild_conversation_correlations(uuid,uuid[],timestamptz[])')
  AND p.oid IS DISTINCT FROM to_regprocedure('public.certify_conversation_coverage(uuid)')
  AND (NOT $2::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.publish_conversation_global_hours(uuid,uuid[],timestamptz[])'))
  AND (NOT $2::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.conversation_global_source_floor(uuid)'))
  AND (NOT $2::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.conversation_global_source_bounds(uuid)'))
  AND (NOT $2::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.certify_conversation_global_coverage(uuid)'))
  AND (NOT $3::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.publish_health_projection_reports(uuid,uuid,timestamptz,integer)'))
  AND (NOT $3::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.publish_health_projection_hours(uuid,uuid[],timestamptz[],integer)'))
  AND (NOT $3::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.enqueue_health_projection_backfill(uuid,date,integer)'))
  AND (NOT $3::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.readmodel_health_privacy_level(uuid)'))
  AND (NOT $3::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.prepare_health_provider_epoch(uuid,integer)'))
  AND (NOT $4::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.recovery_worker_boot_proof(text,text)'))
 AND (NOT $5::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.publish_legacy_overview_hours(uuid,uuid[],timestamptz[])'))
 AND (NOT $5::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.enqueue_legacy_overview_day(uuid,timestamptz,integer)'))
 AND (NOT $5::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.purge_legacy_overview(uuid,integer)'))
 AND (NOT $5::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.next_legacy_overview_day(uuid)'))
 AND (NOT $6::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.publish_shadow_overview_hours(uuid,uuid[],timestamptz[])'))
 AND (NOT $6::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.enqueue_shadow_overview_day(uuid,timestamptz,integer)'))
 AND (NOT $6::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.purge_shadow_overview(uuid,integer)'))
 AND (NOT $6::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.next_shadow_overview_day(uuid)'))
 AND (NOT $7::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.publish_discovery_current_devices(uuid,uuid[])'))
 AND (NOT $7::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.maintain_discovery_current(uuid,integer)'))
 AND (NOT $8::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.publish_content_hours(uuid,uuid[],timestamptz[])'))
 AND (NOT $8::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.enqueue_content_day(uuid,timestamptz,integer)'))
 AND (NOT $8::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.next_content_day(uuid)'))
 AND (NOT $8::boolean OR p.oid IS DISTINCT FROM to_regprocedure('public.purge_content_envelopes(uuid,integer)'))
  AND has_function_privilege($1,p.oid,'EXECUTE'))
 AND NOT EXISTS(SELECT 1 FROM pg_attribute a WHERE a.attrelid='public.organizations'::regclass AND a.attnum>0 AND NOT a.attisdropped
  AND a.attname NOT IN ('id','parent_id') AND has_column_privilege($1,a.attrelid,a.attnum,'SELECT'))
 AND NOT EXISTS(SELECT 1 FROM pg_attribute a WHERE a.attrelid='public.settings'::regclass AND a.attnum>0 AND NOT a.attisdropped
  AND a.attname NOT IN ('organization_id','retention_days') AND has_column_privilege($1,a.attrelid,a.attnum,'SELECT'))
 AND NOT has_any_column_privilege($1,'public.shadow_content','SELECT')
 AND NOT EXISTS(SELECT 1 FROM pg_attribute a WHERE a.attrelid='public.devices'::regclass AND a.attnum>0 AND NOT a.attisdropped
  AND a.attname NOT IN ('id','organization_id') AND has_column_privilege($1,a.attrelid,a.attnum,'SELECT'))
 AND NOT EXISTS(SELECT 1 FROM pg_attribute a WHERE a.attrelid='public.shadow_events'::regclass AND a.attnum>0 AND NOT a.attisdropped
 AND a.attname NOT IN ('organization_id','device_id','id','occurred_at','detector','provider','action') AND has_column_privilege($1,a.attrelid,a.attnum,'SELECT'))`, role, globalConversations, health, workerProof, legacy, shadow, discovery, content).Scan(&safe); err != nil {
		return err
	} else if !safe {
		return errors.New("projection principal has excessive inherited source privileges")
	}
	return nil
}

func revokeLegacyReadmodelReadiness(ctx context.Context, tx pgx.Tx, quotedRole string) error {
	var installed bool
	if err := tx.QueryRow(ctx, `SELECT to_regprocedure('public.readmodel_projector_ready()') IS NOT NULL`).Scan(&installed); err != nil {
		return err
	}
	if installed {
		_, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.readmodel_projector_ready() FROM PUBLIC,`+quotedRole)
		return err
	}
	return nil
}
