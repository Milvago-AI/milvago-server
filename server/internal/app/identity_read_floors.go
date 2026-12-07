package app

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

//go:embed identity_read_floors.sql
var identityReadFloorsSQL string

// Root-policy foundation only. Default activation and inherited Enterprise
// policies require their complete propagation and reparenting protocol first.
func initializeIdentityReadFloors(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	return withConversationGlobalCatalog(ctx, tx, func() error {
		ready, err := identityBindingProtocolAvailable(ctx, tx)
		if err != nil {
			return err
		}
		if !ready {
			return errors.New("identity retention floors require their binding protocol")
		}
		if err = validateIdentityFloorReadmodelFoundation(ctx, tx); err != nil {
			return err
		}
		if err = validateConversationGlobalIndexContract(ctx, tx, "identity_binding_windows", conversationGlobalIndex{
			"identity_binding_windows_until", []string{"organization_id", "until_at", "device_id", "bound_at"}, nil, `subject_present`,
		}); err != nil {
			return err
		}
		if err = initializeBoundedReadMigration(ctx, tx, identityReadFloorsSQL); err != nil {
			return err
		}
		roles := []string{runtimeRole, projectorRole}
		if err = restrictConversationGlobalRelation(ctx, tx, "public.identity_read_floors", roles); err != nil {
			return err
		}
		if err = validateConversationGlobalRelation(ctx, tx, conversationGlobalRelation{
			name: "identity_read_floors", columns: []string{"organization_id", "retained_after", "updated_at"}, keys: []string{"organization_id"},
			checks:  []string{`isfinite(retained_after)`, `isfinite(updated_at)`, `retained_after<=updated_at`},
			foreign: []conversationGlobalForeignKey{{"organizations", []string{"organization_id"}, []string{"id"}}},
		}, roles); err != nil {
			return err
		}
		for _, signature := range []string{"advance_identity_read_floor()", "identity_retained_after(uuid)"} {
			for _, role := range roles {
				if _, err = tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.`+signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
					return err
				}
			}
			read := signature == "identity_retained_after(uuid)"
			if read {
				if _, err = tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.`+signature+` TO `+pgx.Identifier{runtimeRole}.Sanitize()); err != nil {
					return err
				}
			}
			var valid bool
			if err = tx.QueryRow(ctx, `SELECT (p.proowner=current_user::regrole AND p.prosecdef AND p.proparallel='u' AND NOT p.proretset
 AND p.prokind='f' AND p.pronargdefaults=0 AND p.provariadic=0 AND p.proisstrict=$3
 AND p.provolatile=CASE WHEN $3 THEN 's'::"char" ELSE 'v'::"char" END
 AND p.prorettype=CASE WHEN $3 THEN 'timestamptz'::regtype ELSE 'trigger'::regtype END
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off'] AND cardinality(p.proconfig)=3
 AND has_function_privilege($1,p.oid,'EXECUTE')=$3 AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner
 AND NOT($3 AND a.grantee=$1::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))) IS TRUE
 FROM pg_proc p WHERE p.oid=to_regprocedure($4)`, runtimeRole, projectorRole, read, "public."+signature).Scan(&valid); err != nil {
				return err
			}
			if !valid {
				return errors.New("identity retention floor has incompatible function authority")
			}
		}
		var valid bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.privacy_settings'::regclass AND tgname='identity_read_floor'
 AND tgfoid='public.advance_identity_read_floor()'::regprocedure AND NOT tgisinternal AND tgenabled='O' AND tgtype=25
 AND NOT tgdeferrable AND tgnargs=0 AND tgqual IS NULL
 AND cardinality(tgattr)=1 AND tgattr[0]=(SELECT attnum FROM pg_attribute WHERE attrelid='public.privacy_settings'::regclass AND attname='configuration'))`).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errors.New("identity retention floor trigger is not active")
		}
		return initializeEventIdentityMetadataView(ctx, tx, pgx.Identifier{runtimeRole}.Sanitize())
	})
}

// A floor cannot be published while old private readers still trust a wider
// caller GUC. Check the embedded owner entries before changing policy authority.
func validateIdentityFloorReadmodelFoundation(ctx context.Context, tx pgx.Tx) error {
	for _, entry := range []struct {
		signature, source, tag string
		definer                bool
	}{
		{"effective_identity_read_cutoff(uuid,timestamptz)", readmodelAccountsSQL, "$cutoff$", false},
		{"read_presence_platform_state(uuid,timestamptz,timestamptz,integer,integer,text[])", readmodelAccountsReadsSQL, "$state$", false},
		{"rebuild_presence_account_hours(uuid,uuid[],timestamptz[],integer)", readmodelAccountsPublishSQL, "$hours$", true},
		{"purge_readmodel_account_keys(uuid,integer,integer)", readmodelAccountsMaintenanceSQL, "$purge$", true},
		{"rebuild_presence_platform_snapshot(uuid,integer)", readmodelSnapshotSQL, "$publish$", true},
		{"current_presence_ready(uuid,integer,boolean)", readmodelSnapshotSQL, "$ready$", true},
		{"read_current_presence_platform_rows(uuid,integer,integer,text[],boolean)", readmodelSnapshotSQL, "$current$", true},
	} {
		marker := "AS " + entry.tag
		if strings.Count(entry.source, marker) != 1 {
			return errors.New("identity floor embedded model contract is ambiguous")
		}
		body := entry.source[strings.Index(entry.source, marker)+len(marker):]
		end := strings.Index(body, entry.tag+";")
		if end < 0 {
			return errors.New("identity floor embedded model contract is incomplete")
		}
		digest := sha256.Sum256([]byte(strings.ReplaceAll(body[:end], "\r\n", "\n")))
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure($1)
 AND p.proowner=current_user::regrole AND p.prosecdef=$2 AND p.proisstrict AND p.prokind='f' AND p.proretset=$4
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND (p.proconfig @> ARRAY['search_path=pg_catalog'] OR p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp'])
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$3)`, "public."+entry.signature, entry.definer, hex.EncodeToString(digest[:]), entry.tag == "$state$" || entry.tag == "$current$").Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errors.New("identity retention floors require upgraded private account and cache entries")
		}
	}
	var column bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('public.readmodel_presence_snapshots') AND attname='identity_cutoff' AND atttypid='timestamptz'::regtype AND attnotnull AND NOT attisdropped)`).Scan(&column); err != nil {
		return err
	}
	if !column {
		return errors.New("identity retention floors require upgraded private cache storage")
	}
	return nil
}
