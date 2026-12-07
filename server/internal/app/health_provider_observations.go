package app

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed health_provider_observations.sql
var healthProviderObservationsSQL string

func prepareExistingHealthProviderIndexes(ctx context.Context, pool *pgxpool.Pool) error {
	var exists bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('public.health_provider_observations') IS NOT NULL`).Scan(&exists); err != nil || !exists {
		return err
	}
	for _, profile := range []string{"health_provider_retirement", "health_provider_expiry", "health_provider_transition", "health_provider_generation", "health_provider_history"} {
		if err := finishProductionReadmodelIndex(ctx, pool, func(ctx context.Context, pool *pgxpool.Pool) (conversationIndexPass, error) {
			return prepareReadmodelWorkIndexBatch(ctx, pool, profile)
		}); err != nil {
			return fmt.Errorf("prepare %s: %w", profile, err)
		}
	}
	return nil
}

func healthProviderObservationContract() conversationGlobalRelation {
	return conversationGlobalRelation{
		name: "health_provider_observations", hash: true,
		columns: []string{"organization_id", "device_id", "report_id", "received_at", "provider", "revision", "window_end", "expires_at", "until_at", "navigations", "network", "dom", "responses", "generation", "stream", "transition_at", "window_start"},
		keys:    []string{"organization_id", "device_id", "report_id", "received_at", "provider"},
		checks: []string{`isfinite(received_at)`, `provider ~ '^[a-z0-9][a-z0-9._-]{0,63}$'`, `revision>=0`, `isfinite(window_end)`, `isfinite(expires_at)`, `isfinite(until_at) AND until_at<=expires_at AND until_at<=window_end+interval '336 hours'`,
			`navigations BETWEEN 0 AND 1000000`, `network BETWEEN 0 AND 1000000`, `dom BETWEEN 0 AND 1000000`, `responses BETWEEN 0 AND 1000000`,
			`generation>=0`, `stream IN (0,1,2)`, `(generation=0 AND stream=0 AND transition_at='infinity'::timestamptz) OR (generation>0 AND isfinite(transition_at))`, `isfinite(window_start) AND window_start<=window_end`},
		defaults: map[string]string{"generation": "0", "stream": "0", "transition_at": "'infinity'::timestamptz"},
		foreign:  []conversationGlobalForeignKey{{"devices", []string{"organization_id", "device_id"}, []string{"organization_id", "id"}}},
	}
}

func initializeHealthProviderObservations(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid health provider observation principals")
	}
	indices := []conversationGlobalIndex{
		{"health_provider_observations_retirement", []string{"organization_id", "received_at", "device_id", "report_id", "provider"}, nil, ""},
		{"health_provider_observations_expiry", []string{"organization_id", "until_at", "device_id", "report_id", "received_at", "provider"}, nil, ""},
		{"health_provider_observations_transition", []string{"organization_id", "transition_at", "device_id", "report_id", "received_at", "provider"}, nil, ""},
		{"health_provider_observations_generation", []string{"organization_id", "generation", "device_id", "report_id", "received_at", "provider"}, nil, ""},
		{"health_provider_observations_history", []string{"organization_id", "window_end", "device_id", "report_id", "received_at", "provider"}, []string{"window_start", "expires_at", "until_at", "revision", "navigations", "network", "dom", "responses"}, ""},
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.health_provider_observations') IS NOT NULL`).Scan(&exists); err != nil {
		return err
	}
	// Existing serving data must never cause an ordinary blocking index rebuild.
	if exists {
		for _, index := range indices {
			if err := validateConversationGlobalIndexContract(ctx, tx, "health_provider_observations", index); err != nil {
				return err
			}
		}
	}
	if err := initializeBoundedReadMigration(ctx, tx, healthProviderObservationsSQL); err != nil {
		return err
	}
	roles := []string{runtimeRole, projectorRole}
	if err := restrictConversationGlobalRelation(ctx, tx, "public.health_provider_observations", roles); err != nil {
		return err
	}
	if err := validateConversationGlobalRelation(ctx, tx, healthProviderObservationContract(), roles); err != nil {
		return err
	}
	for n := range 16 {
		leaf := fmt.Sprintf("milvago_storage.health_provider_observations_h%02d", n)
		if err := restrictConversationGlobalRelation(ctx, tx, leaf, roles); err != nil {
			return err
		}
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=c.oid)
 AND EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid AND inhparent='public.health_provider_observations'::regclass)
 AND pg_get_expr(c.relpartbound,c.oid)=$2
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM unnest($3::text[]) r(role) WHERE has_table_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN') OR has_any_column_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
 FROM pg_class c WHERE c.oid=to_regclass($1)`, leaf, fmt.Sprintf("FOR VALUES WITH (modulus 16, remainder %d)", n), roles).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errors.New("health provider observation leaf has incompatible storage or authority")
		}
		if !exists {
			if err := initializeFactLeafVacuum(ctx, tx, leaf, "health_provider_observations"); err != nil {
				return err
			}
		}
	}
	for _, index := range indices {
		if err := validateConversationGlobalIndexContract(ctx, tx, "health_provider_observations", index); err != nil {
			return err
		}
	}
	for _, role := range roles {
		if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.replace_health_provider_observations(uuid,jsonb,timestamptz) FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT p.proowner=current_user::regrole AND NOT p.prosecdef AND p.provolatile='v' AND p.proparallel='u'
 AND p.proisstrict AND NOT p.proretset AND p.prorettype='bigint'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND cardinality(p.proconfig)=2
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','TimeZone=UTC']
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
 FROM pg_proc p WHERE p.oid='public.replace_health_provider_observations(uuid,jsonb,timestamptz)'::regprocedure`, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("health provider replacement has incompatible authority")
	}
	return nil
}
