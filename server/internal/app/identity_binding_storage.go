package app

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

//go:embed identity_binding_windows.sql
var identityBindingWindowsSQL string

// An opaque zero subject with subject_present=false is an explicit removed
// identity, not a real zero-UUID subject. Erased windows survive that removal.
func initializeIdentityBindingWindows(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	return withConversationGlobalCatalog(ctx, tx, func() error {
		if err := prepareIdentityBindingExtension(ctx, tx); err != nil {
			return err
		}
		var existed bool
		if err := tx.QueryRow(ctx, `SELECT to_regclass('public.identity_binding_windows') IS NOT NULL`).Scan(&existed); err != nil {
			return err
		}
		if err := initializeBoundedReadMigration(ctx, tx, identityBindingWindowsSQL); err != nil {
			return err
		}
		roles := []string{runtimeRole, projectorRole}
		if err := restrictConversationGlobalRelation(ctx, tx, "public.identity_binding_windows", roles); err != nil {
			return err
		}
		spec := conversationGlobalRelation{
			name: "identity_binding_windows", hash: true,
			columns: []string{"organization_id", "device_id", "bound_at", "until_at", "binding_period", "subject_id", "subject_present", "erased", "identity_until", "expires_at"},
			keys:    []string{"organization_id", "device_id", "bound_at"},
			checks: []string{`isfinite(bound_at)`, `isfinite(until_at)`, `isfinite(identity_until)`, `isfinite(expires_at)`,
				`until_at>bound_at AND until_at<=bound_at+interval '8 hours'`, `binding_period=tstzrange(bound_at,until_at,'[)')`,
				`identity_until>=until_at AND identity_until<=until_at+1095*interval '24 hours' AND expires_at>=identity_until AND expires_at<=until_at+1096*interval '24 hours'`,
				`subject_present OR subject_id='00000000-0000-0000-0000-000000000000'::uuid`, `NOT erased OR NOT subject_present`},
			foreign: []conversationGlobalForeignKey{{"organizations", []string{"organization_id"}, []string{"id"}}, {"devices", []string{"organization_id", "device_id"}, []string{"organization_id", "id"}}},
		}
		if err := validateConversationGlobalRelation(ctx, tx, spec, roles); err != nil {
			return err
		}
		// Only a newly created, still-unpublished empty table gets ordinary indexes.
		// Missing indexes on existing storage require explicit online preparation.
		if !existed {
			if _, err := tx.Exec(ctx, `CREATE INDEX identity_binding_windows_subject ON public.identity_binding_windows(organization_id,subject_id,device_id,bound_at) WHERE subject_present AND NOT erased;
 CREATE INDEX identity_binding_windows_identity_due ON public.identity_binding_windows(organization_id,identity_until,device_id,bound_at) WHERE subject_present;
 CREATE INDEX identity_binding_windows_until ON public.identity_binding_windows(organization_id,until_at,device_id,bound_at) WHERE subject_present;
 CREATE INDEX identity_binding_windows_expiry ON public.identity_binding_windows(organization_id,expires_at,device_id,bound_at)`); err != nil {
				return err
			}
		}
		for _, index := range []conversationGlobalIndex{
			{"identity_binding_windows_subject", []string{"organization_id", "subject_id", "device_id", "bound_at"}, nil, `subject_present AND NOT erased`},
			{"identity_binding_windows_identity_due", []string{"organization_id", "identity_until", "device_id", "bound_at"}, nil, `subject_present`},
			{"identity_binding_windows_until", []string{"organization_id", "until_at", "device_id", "bound_at"}, nil, `subject_present`},
			{"identity_binding_windows_expiry", []string{"organization_id", "expires_at", "device_id", "bound_at"}, nil, ""},
		} {
			if err := validateConversationGlobalIndexContract(ctx, tx, spec.name, index); err != nil {
				return err
			}
		}
		if err := validateIdentityBindingTemporalKey(ctx, tx); err != nil {
			return err
		}
		for n := 0; n < 16; n++ {
			name := fmt.Sprintf("identity_binding_windows_h%02d", n)
			qualified := pgx.Identifier{"milvago_storage", name}.Sanitize()
			if err := restrictConversationGlobalRelation(ctx, tx, qualified, roles); err != nil {
				return err
			}
			var valid bool
			if err := tx.QueryRow(ctx, `SELECT (c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=c.oid)
 AND EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid AND inhparent='public.identity_binding_windows'::regclass)
 AND pg_get_expr(c.relpartbound,c.oid)=$2
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM unnest($3::text[]) r(role) WHERE has_table_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN') OR has_any_column_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))) IS TRUE
 FROM pg_class c WHERE c.oid=to_regclass($1)`, qualified, fmt.Sprintf("FOR VALUES WITH (modulus 16, remainder %d)", n), roles).Scan(&valid); err != nil {
				return err
			}
			if !valid {
				return errors.New("identity binding hash leaf has incompatible ownership, scope or privileges")
			}
			if !existed {
				if err := initializeFactLeafVacuum(ctx, tx, qualified, spec.name); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func prepareIdentityBindingExtension(ctx context.Context, tx pgx.Tx) error {
	var installed bool
	if err := tx.QueryRow(ctx, `SELECT to_regnamespace('milvago_identity_extensions') IS NOT NULL`).Scan(&installed); err != nil {
		return err
	}
	if !installed {
		if _, err := tx.Exec(ctx, `CREATE SCHEMA milvago_identity_extensions; REVOKE ALL ON SCHEMA milvago_identity_extensions FROM PUBLIC`); err != nil {
			return err
		}
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT (n.nspowner=current_user::regrole AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) a WHERE a.grantee<>n.nspowner)) IS TRUE FROM pg_namespace n WHERE n.oid='milvago_identity_extensions'::regnamespace`).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("identity binding extension schema has incompatible ownership or privileges")
	}
	if _, err := tx.Exec(ctx, `CREATE EXTENSION IF NOT EXISTS btree_gist WITH SCHEMA milvago_identity_extensions`); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT (e.extowner=current_user::regrole AND e.extnamespace='milvago_identity_extensions'::regnamespace AND e.extversion=a.default_version) IS TRUE FROM pg_extension e JOIN pg_available_extensions a ON a.name=e.extname WHERE e.extname='btree_gist'`).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("identity binding extension requires the owned version shipped with PostgreSQL")
	}
	return nil
}

func validateIdentityBindingTemporalKey(ctx context.Context, tx pgx.Tx) error {
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint k JOIN pg_class c ON c.oid=k.conindid JOIN pg_index i ON i.indexrelid=c.oid JOIN pg_am am ON am.oid=c.relam
 WHERE k.conrelid='public.identity_binding_windows'::regclass AND k.contype='u' AND k.convalidated AND NOT k.condeferrable
 AND pg_get_constraintdef(k.oid)='UNIQUE (organization_id, device_id, binding_period WITHOUT OVERLAPS)'
 AND c.relowner=current_user::regrole AND c.relkind='I' AND am.amname='gist' AND i.indisvalid AND i.indisready AND i.indislive
 AND i.indnkeyatts=3 AND i.indnatts=3 AND i.indexprs IS NULL AND i.indpred IS NULL
 AND NOT EXISTS(SELECT 1 FROM unnest(i.indclass) classes(oid) JOIN pg_opclass op ON op.oid=classes.oid WHERE NOT op.opcdefault)
 AND NOT EXISTS(SELECT 1 FROM unnest(i.indoption) o(value) WHERE o.value<>0)
 AND (SELECT count(*)=16 AND bool_and(child.indisvalid AND child.indisready AND child.indislive AND child.indclass=i.indclass AND child.indcollation=i.indcollation AND child.indoption=i.indoption)
 FROM pg_inherits h JOIN pg_index child ON child.indexrelid=h.inhrelid WHERE h.inhparent=c.oid))`).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("identity binding windows require their native non-overlap key")
	}
	return nil
}
