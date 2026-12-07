package app

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

//go:embed readmodel_health_totals.sql
var readmodelHealthTotalsSQL string

func initializeReadmodelHealthTotals(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid health aggregate principals")
	}
	if err := initializeBoundedReadMigration(ctx, tx, readmodelHealthTotalsSQL); err != nil {
		return err
	}
	roles := []string{runtimeRole, projectorRole}
	commonColumns := []string{"generation", "provider", "revision", "current_reports", "previous_reports", "navigations", "network", "dom", "responses", "previous_prompts"}
	commonChecks := []string{`generation>0`, `provider ~ '^[a-z0-9][a-z0-9._-]{0,63}$'`, `revision>=0`, `current_reports>=0`, `previous_reports>=0`,
		`navigations>=0`, `network>=0`, `dom>=0`, `responses>=0`, `previous_prompts>=0`, `previous_reports>0 OR previous_prompts=0`}
	specs := []conversationGlobalRelation{
		{name: "health_provider_device_totals", hash: true,
			columns: append([]string{"organization_id", "device_id"}, commonColumns...), keys: []string{"organization_id", "device_id", "generation", "provider", "revision"},
			checks:  append(append([]string{}, commonChecks...), `current_reports>0 OR (navigations=0 AND network=0 AND dom=0 AND responses=0)`),
			foreign: []conversationGlobalForeignKey{{"devices", []string{"organization_id", "device_id"}, []string{"organization_id", "id"}}}},
		{name: "health_provider_totals",
			columns: []string{"organization_id", "generation", "provider", "revision", "devices_reporting", "current_reports", "previous_reports", "navigations", "network", "dom", "responses", "previous_prompts"},
			keys:    []string{"organization_id", "generation", "provider", "revision"},
			checks:  append(append([]string{}, commonChecks...), `devices_reporting>=0`, `current_reports>0 OR (devices_reporting=0 AND navigations=0 AND network=0 AND dom=0 AND responses=0)`),
			foreign: []conversationGlobalForeignKey{{"organizations", []string{"organization_id"}, []string{"id"}}}},
	}
	for _, spec := range specs {
		qualified := pgx.Identifier{"public", spec.name}.Sanitize()
		if err := restrictConversationGlobalRelation(ctx, tx, qualified, roles); err != nil {
			return err
		}
		if err := validateConversationGlobalRelation(ctx, tx, spec, roles); err != nil {
			return err
		}
	}
	for n := -1; n < 16; n++ {
		relation := "public.health_provider_device_totals"
		if n >= 0 {
			relation = fmt.Sprintf("milvago_storage.health_provider_device_totals_h%02d", n)
			if err := restrictConversationGlobalRelation(ctx, tx, relation, roles); err != nil {
				return err
			}
			var valid bool
			if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=c.oid)
 AND EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid AND inhparent='public.health_provider_device_totals'::regclass)
 AND pg_get_expr(c.relpartbound,c.oid)=$2
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM unnest($3::text[]) r(role) WHERE has_table_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN') OR has_any_column_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
 FROM pg_class c WHERE c.oid=to_regclass($1)`, relation, fmt.Sprintf("FOR VALUES WITH (modulus 16, remainder %d)", n), roles).Scan(&valid); err != nil {
				return err
			}
			if !valid {
				return errors.New("health aggregate leaf has incompatible storage or authority")
			}
		}
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT count(*)=3 AND bool_and(t.tgenabled='O' AND t.tgnargs=0 AND t.tgqual IS NULL AND cardinality(t.tgattr)=0
 AND NOT t.tgdeferrable AND t.tgfoid='public.project_health_provider_device_totals()'::regprocedure
 AND ((t.tgname='health_device_totals_insert' AND t.tgtype=4 AND t.tgoldtable IS NULL AND t.tgnewtable='new_device_totals')
 OR (t.tgname='health_device_totals_update' AND t.tgtype=16 AND t.tgoldtable='old_device_totals' AND t.tgnewtable='new_device_totals')
 OR (t.tgname='health_device_totals_delete' AND t.tgtype=8 AND t.tgoldtable='old_device_totals' AND t.tgnewtable IS NULL)))
 FROM pg_trigger t WHERE t.tgrelid=to_regclass($1) AND NOT t.tgisinternal`, relation).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errors.New("health aggregate transition triggers are incomplete")
		}
	}
	for _, signature := range []string{"require_health_provider_epoch_lock(uuid)", "apply_health_provider_global_delta(uuid,jsonb)", "apply_health_provider_device_delta(uuid,jsonb)", "project_health_provider_device_totals()"} {
		for _, role := range roles {
			if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.`+signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
				return err
			}
		}
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT count(*)=4 AND bool_and(p.proowner=current_user::regrole AND p.proparallel='u'
 AND p.prosecdef=(p.pronargs=0) AND p.proisstrict=(p.pronargs<>0) AND NOT p.proretset AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.provolatile=CASE WHEN p.pronargs=1 THEN 's'::"char" ELSE 'v'::"char" END
 AND p.prorettype=CASE WHEN p.pronargs=0 THEN 'trigger'::regtype ELSE 'bigint'::regtype END
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))
 FROM pg_proc p WHERE p.oid=ANY(ARRAY['public.require_health_provider_epoch_lock(uuid)'::regprocedure,
 'public.apply_health_provider_global_delta(uuid,jsonb)'::regprocedure,'public.apply_health_provider_device_delta(uuid,jsonb)'::regprocedure,
 'public.project_health_provider_device_totals()'::regprocedure])`, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("health aggregate functions have incompatible authority")
	}
	return nil
}
