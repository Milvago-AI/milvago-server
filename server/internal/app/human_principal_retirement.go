package app

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
)

//go:embed human_principal_retirement.sql
var humanPrincipalRetirementSQL string

// Historical rows keep their UUID. Only verified private recovery may replace
// personal fields with an opaque, non-authenticating tombstone.
func initializeHumanPrincipalRetirement(ctx context.Context, tx pgx.Tx) error {
	legacy, scoped, err := validateHumanPrincipalNamespace(ctx, tx, true)
	if err != nil || legacy || !scoped {
		return errRecoveryJournalEvidence
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.users,ONLY public.memberships IN ACCESS EXCLUSIVE MODE NOWAIT`); err != nil {
		return err
	}
	var exists bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid='public.users'::regclass AND attname='recovery_retired' AND NOT attisdropped)`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		// Creation is atomic. Any pre-existing function, index or trigger conflicts
		// rather than repairing storage that might already encode retired identity.
		if _, err = tx.Exec(ctx, humanPrincipalRetirementSQL); err != nil {
			return err
		}
	}
	return validateHumanPrincipalRetirement(ctx, tx)
}

// The same contract is observable by a read-only runtime; no schema authority
// or self-healing is needed to refuse a weakened guard.
func validateHumanPrincipalRetirement(ctx context.Context, tx pgx.Tx) error {
	userBody, err := membershipRecoveryFunctionBody(humanPrincipalRetirementSQL, "$retirement$")
	if err != nil {
		return err
	}
	memberBody, err := membershipRecoveryFunctionBody(humanPrincipalRetirementSQL, "$active$")
	if err != nil {
		return err
	}
	var valid bool
	err = tx.QueryRow(ctx, `WITH storage AS(
 SELECT c.* FROM pg_catalog.pg_class c WHERE c.oid='public.users'::regclass
 ), guards AS(
 SELECT 'public.users'::regclass rel,'human_principal_retirement'::text name,31 type,
 'public.protect_human_principal_retirement()'::text fn,$1::text body
 UNION ALL SELECT 'public.memberships'::regclass,'membership_active_principal',23,
 'public.require_active_membership_principal()',$2
 ) SELECT c.relkind='r' AND c.relpersistence='p' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
 AND c.relowner=(SELECT relowner FROM pg_catalog.pg_class WHERE oid='public.organizations'::regclass)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_rewrite WHERE ev_class=c.oid)
 AND (SELECT count(*)=1 AND bool_and(a.atttypid='boolean'::regtype AND a.attnotnull AND a.attgenerated='' AND a.attidentity=''
 AND d.oid IS NOT NULL AND pg_catalog.pg_get_expr(d.adbin,d.adrelid)='false')
 FROM pg_catalog.pg_attribute a LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE a.attrelid=c.oid AND a.attname='recovery_retired' AND NOT a.attisdropped)
 AND (SELECT count(*)=2 AND bool_and(
 (SELECT count(*)=1 AND bool_and(t.tgenabled='A' AND t.tgtype=g.type AND t.tgnargs=0 AND t.tgqual IS NULL
 AND cardinality(t.tgattr)=0 AND NOT t.tgdeferrable AND NOT t.tginitdeferred AND t.tgfoid=pg_catalog.to_regprocedure(g.fn))
 FROM pg_catalog.pg_trigger t WHERE t.tgrelid=g.rel AND t.tgname=g.name AND NOT t.tgisinternal)
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=pg_catalog.to_regprocedure(g.fn)
 AND p.proowner=c.relowner AND NOT p.prosecdef AND NOT p.proisstrict AND NOT p.proretset AND NOT p.proleakproof
 AND p.prorettype='trigger'::regtype AND p.prokind='f' AND p.provolatile='v' AND p.proparallel='u'
 AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.proargtypes=''::oidvector
 AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
 AND p.proconfig=ARRAY['search_path=pg_catalog'] AND p.prosrc=g.body
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))) FROM guards g)
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class x ON x.oid=i.indexrelid
 JOIN pg_catalog.pg_am am ON am.oid=x.relam JOIN pg_catalog.pg_opclass op ON op.oid=i.indclass[0]
 WHERE i.indexrelid=pg_catalog.to_regclass('public.users_active_recovery_lookup') AND i.indrelid=c.oid
 AND x.relowner=c.relowner AND x.relkind='i' AND x.relpersistence='p' AND am.amname='btree'
 AND i.indisvalid AND i.indisready AND i.indislive AND NOT i.indisunique AND NOT i.indisprimary
 AND i.indnkeyatts=1 AND i.indnatts=1 AND i.indexprs IS NULL AND i.indoption[0]=0 AND i.indcollation[0]=0
 AND i.indkey[0]=(SELECT attnum FROM pg_catalog.pg_attribute WHERE attrelid=c.oid AND attname='id' AND NOT attisdropped)
 AND op.opcnamespace='pg_catalog'::regnamespace AND op.opcname='uuid_ops'
 AND pg_catalog.pg_get_expr(i.indpred,i.indrelid)='(NOT recovery_retired)') FROM storage c`, userBody, memberBody).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("principal retirement storage or protection is incompatible")
	}
	return nil
}
