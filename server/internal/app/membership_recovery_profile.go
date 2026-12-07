package app

import (
	"context"
	_ "embed"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

//go:embed membership_recovery_profile.sql
var membershipRecoveryProfileSQL string

func membershipRecoveryFunctionBody(source, delimiter string) (string, error) {
	_, rest, found := strings.Cut(source, "AS "+delimiter)
	if !found {
		return "", errors.New("membership recovery function source is unavailable")
	}
	body, _, found := strings.Cut(rest, delimiter)
	if !found {
		return "", errors.New("membership recovery function source is incomplete")
	}
	return body, nil
}

// Once a profile exists, repairing a lost generation column or a weakened guard
// could make old journal facts appear unrelated to newly generated identities.
func validateMembershipRecoveryGenerationGuard(ctx context.Context, tx pgx.Tx) error {
	body, err := membershipRecoveryFunctionBody(membershipRecoveryGenerationSQL, "$function$")
	if err != nil {
		return err
	}
	var valid bool
	err = tx.QueryRow(ctx, `SELECT c.relkind='r' AND c.relpersistence='p' AND c.relowner=current_user::regrole
 AND c.relrowsecurity AND c.relforcerowsecurity
 AND EXISTS(SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attname='recovery_generation'
 AND a.atttypid='uuid'::regtype AND a.attnotnull AND a.atthasdef AND NOT a.attisdropped AND a.attgenerated='' AND a.attidentity='')
 AND (SELECT count(*)=1 AND bool_and(t.tgenabled='A' AND t.tgtype=23 AND t.tgnargs=0 AND t.tgqual IS NULL
 AND cardinality(t.tgattr)=0 AND NOT t.tgdeferrable AND t.tgfoid=to_regprocedure('public.protect_membership_recovery_generation()'))
 FROM pg_trigger t WHERE t.tgrelid=c.oid AND t.tgname='membership_recovery_generation' AND NOT t.tgisinternal)
 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('public.protect_membership_recovery_generation()')
 AND p.proowner=c.relowner AND NOT p.prosecdef AND NOT p.proisstrict AND NOT p.proretset AND p.prorettype='trigger'::regtype
 AND p.provolatile='v' AND p.proparallel='u' AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND p.proconfig=ARRAY['search_path=pg_catalog'] AND p.prosrc=$1
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))
 FROM pg_class c WHERE c.oid=to_regclass('public.memberships')`, body).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("existing membership recovery profile has incompatible generation storage")
	}
	return nil
}

func validateMembershipRecoveryProfile(ctx context.Context, tx pgx.Tx) error {
	body, err := membershipRecoveryFunctionBody(membershipRecoveryProfileSQL, "$profile$")
	if err != nil {
		return err
	}
	var valid bool
	err = tx.QueryRow(ctx, `SELECT c.relkind='r' AND c.relpersistence='p' AND c.relowner=current_user::regrole
 AND c.relrowsecurity AND c.relforcerowsecurity
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND (SELECT count(*)=2 AND bool_and(a.attnotnull AND a.attgenerated='' AND a.attidentity='' AND a.attacl IS NULL
 AND ((a.attnum=1 AND a.attname='singleton' AND a.atttypid='boolean'::regtype AND a.atthasdef)
 OR(a.attnum=2 AND a.attname='epoch' AND a.atttypid='uuid'::regtype AND NOT a.atthasdef)))
 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped)
 AND (SELECT count(*)=1 AND bool_and(p.polname='profile_owner' AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
 AND pg_get_expr(p.polqual,p.polrelid)='true' AND pg_get_expr(p.polwithcheck,p.polrelid)='true') FROM pg_policy p WHERE p.polrelid=c.oid)
 AND (SELECT count(*)=6 AND bool_and(k.convalidated AND k.conenforced AND NOT k.condeferrable)
 AND count(*) FILTER(WHERE k.contype='p' AND k.conkey=ARRAY[1::smallint])=1
 AND count(*) FILTER(WHERE k.contype='u' AND k.conkey=ARRAY[2::smallint])=1
 AND count(*) FILTER(WHERE k.contype='n' AND k.conkey=ARRAY[1::smallint])=1
 AND count(*) FILTER(WHERE k.contype='n' AND k.conkey=ARRAY[2::smallint])=1
 AND count(*) FILTER(WHERE k.contype='c' AND pg_get_expr(k.conbin,k.conrelid)='singleton')=1
 AND count(*) FILTER(WHERE k.contype='c' AND pg_get_expr(k.conbin,k.conrelid)='(epoch <> ''00000000-0000-0000-0000-000000000000''::uuid)')=1
 FROM pg_constraint k WHERE k.conrelid=c.oid)
 AND (SELECT count(*)=2 AND bool_and(t.tgenabled='A' AND t.tgnargs=0 AND t.tgqual IS NULL AND cardinality(t.tgattr)=0 AND NOT t.tgdeferrable
 AND t.tgfoid=to_regprocedure('public.refuse_membership_recovery_profile_change()')
 AND ((t.tgname='membership_recovery_profile_no_rewrite' AND t.tgtype=27)
 OR(t.tgname='membership_recovery_profile_no_truncate' AND t.tgtype=34))) FROM pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal)
 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('public.refuse_membership_recovery_profile_change()')
 AND p.proowner=c.relowner AND NOT p.prosecdef AND NOT p.proisstrict AND NOT p.proretset AND p.prorettype='trigger'::regtype
 AND p.provolatile='v' AND p.proparallel='u' AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND p.proconfig=ARRAY['search_path=pg_catalog'] AND p.prosrc=$1
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))
 AND NOT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f' AND confrelid=c.oid)
 FROM pg_class c WHERE c.oid=to_regclass('public.membership_recovery_profile')`, body).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("membership recovery profile has incompatible storage or authority")
	}
	if err := tx.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(singleton AND epoch<>'00000000-0000-0000-0000-000000000000'::uuid)
 FROM public.membership_recovery_profile`).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("membership recovery profile lost its durable identity")
	}
	return nil
}
