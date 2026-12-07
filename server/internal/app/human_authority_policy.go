package app

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

type humanAuthorityPolicy struct{ command, role, using, check string }

// Export, replay and serving must observe the same complete authority. An
// additional restrictive policy can silently hide a DELETE; a permissive one
// can expose another organization's data. Neither is a supported customization.
func validateHumanAuthorityPolicies(ctx context.Context, tx pgx.Tx) (resultErr error) {
	var previousPath string
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.current_setting('search_path')`).Scan(&previousPath); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('search_path','pg_catalog,pg_temp',true)`); err != nil {
		return err
	}
	defer func() {
		_, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('search_path',$1,true)`, previousPath)
		if resultErr == nil {
			resultErr = err
		}
	}()
	var valid bool
	if err := tx.QueryRow(ctx, `WITH roots AS(SELECT c.* FROM pg_catalog.pg_class c
 WHERE c.oid=ANY(ARRAY['public.app_config'::regclass,'public.organizations'::regclass,'public.users'::regclass,
 'public.memberships'::regclass,'public.roles'::regclass,'public.settings'::regclass,'public.ldap_directories'::regclass,'public.sso_domains'::regclass]))
 SELECT count(*)=8 AND bool_and(c.relkind='r' AND c.relpersistence='p'
 AND c.relowner=(SELECT relowner FROM pg_catalog.pg_class WHERE oid='public.organizations'::regclass)
 AND CASE WHEN c.relname IN('app_config','organizations','users') THEN NOT c.relrowsecurity AND NOT c.relforcerowsecurity ELSE c.relrowsecurity AND c.relforcerowsecurity END
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_rewrite WHERE ev_class=c.oid)) FROM roots c`).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errRecoveryJournalEvidence
	}
	const tenant = `((CURRENT_USER <> 'milvago_lookup'::name) AND (organization_id = (NULLIF(current_setting('milvago.organization_id'::text, true), ''::text))::uuid))`
	const ssoTenant = `((NOT public.sso_domain_lookup_role()) AND (organization_id = (NULLIF(current_setting('milvago.organization_id'::text, true), ''::text))::uuid))`
	expected := map[string]humanAuthorityPolicy{}
	for _, table := range []string{"memberships", "roles", "settings", "ldap_directories"} {
		expected[table+".tenant"] = humanAuthorityPolicy{"*", "public", tenant, tenant}
	}
	expected["sso_domains.tenant"] = humanAuthorityPolicy{"*", "public", ssoTenant, ssoTenant}
	expected["memberships.identity_lookup"] = humanAuthorityPolicy{"r", "lookup", `((CURRENT_USER = 'milvago_lookup'::name) AND (user_id = (NULLIF(current_setting('milvago.lookup_user'::text, true), ''::text))::uuid))`, ""}
	expected["memberships.subtree_lookup"] = humanAuthorityPolicy{"r", "lookup", `((CURRENT_USER = 'milvago_lookup'::name) AND (current_setting('milvago.lookup_subtree'::text, true) <> ''::text))`, ""}
	expected["roles.identity_lookup"] = humanAuthorityPolicy{"r", "lookup", `((CURRENT_USER = 'milvago_lookup'::name) AND (current_setting('milvago.lookup_user'::text, true) <> ''::text))`, ""}
	expected["sso_domains.identity_lookup"] = humanAuthorityPolicy{"r", "lookup", `(public.sso_domain_lookup_role() AND (verified_at IS NOT NULL) AND (domain = current_setting('milvago.lookup_domain'::text, true)))`, ""}
	rows, err := tx.Query(ctx, `SELECT c.relname,p.polname,p.polcmd::text,p.polpermissive,
 CASE WHEN p.polroles=ARRAY[0::oid] THEN 'public' WHEN p.polroles=ARRAY['milvago_lookup'::regrole::oid] THEN 'lookup' ELSE '' END,
 CASE WHEN p.polqual IS NULL THEN '' WHEN octet_length(p.polqual::text)<=16384 THEN pg_catalog.pg_get_expr(p.polqual,p.polrelid) END,
 CASE WHEN p.polwithcheck IS NULL THEN '' WHEN octet_length(p.polwithcheck::text)<=16384 THEN pg_catalog.pg_get_expr(p.polwithcheck,p.polrelid) END
 FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid=p.polrelid
 WHERE c.oid=ANY(ARRAY['public.app_config'::regclass,'public.organizations'::regclass,'public.users'::regclass,
 'public.memberships'::regclass,'public.roles'::regclass,'public.settings'::regclass,'public.ldap_directories'::regclass,'public.sso_domains'::regclass])
 ORDER BY c.relname,p.polname LIMIT 10`)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for rows.Next() {
		var table, name string
		var permissive bool
		var actual humanAuthorityPolicy
		if err = rows.Scan(&table, &name, &actual.command, &permissive, &actual.role, &actual.using, &actual.check); err != nil {
			rows.Close()
			return err
		}
		key := table + "." + name
		wanted, ok := expected[key]
		if !ok || seen[key] || !permissive || actual != wanted {
			rows.Close()
			return errors.New("human authority policy contract is incompatible")
		}
		seen[key] = true
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if len(seen) != len(expected) {
		return errors.New("human authority policy contract is incomplete")
	}
	// These two functions participate directly in the policy/write contract.
	// Checking policy text alone would miss a substituted helper implementation.
	_, roleSource, ok := strings.Cut(migration, "CREATE OR REPLACE FUNCTION validate_membership_role()")
	if !ok {
		return errRecoveryJournalEvidence
	}
	roleBody, err := membershipRecoveryFunctionBody(roleSource, "$$")
	if err != nil {
		return err
	}
	_, ssoSource, ok := strings.Cut(ssoDomainsMigration, "CREATE OR REPLACE FUNCTION public.sso_domain_lookup_role()")
	if !ok {
		return errRecoveryJournalEvidence
	}
	ssoBody, err := membershipRecoveryFunctionBody(ssoSource, "$$")
	if err != nil {
		return err
	}
	err = tx.QueryRow(ctx, `SELECT
 (SELECT count(*)=1 AND bool_and(t.tgtype=23 AND t.tgenabled IN('O','A') AND t.tgnargs=0 AND t.tgqual IS NULL AND cardinality(t.tgattr)=0
 AND NOT t.tgdeferrable AND NOT t.tginitdeferred AND t.tgfoid='public.validate_membership_role()'::regprocedure)
 FROM pg_catalog.pg_trigger t WHERE t.tgrelid='public.memberships'::regclass AND t.tgname='membership_role_valid' AND NOT t.tgisinternal)
 AND (SELECT count(*)=2 AND bool_and(p.proowner=(SELECT relowner FROM pg_catalog.pg_class WHERE oid='public.users'::regclass)
 AND NOT p.prosecdef AND NOT p.proisstrict AND NOT p.proretset AND NOT p.proleakproof AND p.prokind='f' AND p.proparallel='u'
 AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.proargtypes=''::oidvector AND p.proconfig IS NULL
 AND CASE WHEN p.oid='public.validate_membership_role()'::regprocedure
 THEN p.prorettype='trigger'::regtype AND p.provolatile='v' AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql') AND p.prosrc=$1
 ELSE p.prorettype='boolean'::regtype AND p.provolatile='s' AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='sql') AND p.prosrc=$2 END)
 FROM pg_catalog.pg_proc p WHERE p.oid=ANY(ARRAY['public.validate_membership_role()'::regprocedure,'public.sso_domain_lookup_role()'::regprocedure]))`, roleBody, ssoBody).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("human authority policy helper or write guard is incompatible")
	}
	return validateMembershipVersionView(ctx, tx)
}
