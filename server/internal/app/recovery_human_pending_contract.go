package app

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Captured from the pinned PostgreSQL 18 contract probe, not generated from
// whichever constraints happen to be installed on the database being admitted.
var recoveryHumanPendingChecks = map[string][]string{
	"state":    []string{"(((pending_event IS NULL) AND (pending_hash IS NULL) AND (pending_revision IS NULL) AND (pending_boot IS NULL)) OR ((pending_event IS NOT NULL) AND (pending_hash IS NOT NULL) AND (pending_revision IS NOT NULL) AND (pending_boot IS NOT NULL) AND (pending_revision = revision)))", "(instance ~ '^[0-9a-f]{32}$'::text)", "(octet_length(pending_hash) = 32)", "(pending_boot ~ '^[0-9a-f]{32}$'::text)", "(pending_event ~ '^[0-9a-f]{32}$'::text)", "(pending_revision >= 0)", "(profile <> '00000000-0000-0000-0000-000000000000'::uuid)", "(revision >= 0)", "singleton"},
	"outcomes": []string{"(boot ~ '^[0-9a-f]{32}$'::text)", "(event_id ~ '^[0-9a-f]{32}$'::text)", "(instance ~ '^[0-9a-f]{32}$'::text)", "(octet_length(envelope_hash) = 32)", "(octet_length(evidence_hash) = 32)", "(outcome = 'rejected'::text)", "(profile <> '00000000-0000-0000-0000-000000000000'::uuid)", "(revision >= 0)"},
}

func validateRecoveryHumanAuthority(ctx context.Context, tx pgx.Tx) error {
	application, err := recoveryHumanApplicationPresent(ctx, tx)
	if err != nil {
		return err
	}
	source := recoveryHumanPendingSQL
	if application {
		if err = validateRecoveryHumanApplication(ctx, tx); err != nil {
			return err
		}
		source = recoveryHumanApplicationSQL
	}
	type relation struct {
		name           string
		columns, types []string
		required       []bool
		keys           []int16
		guard          string
	}
	tables := []relation{
		{"state", []string{"singleton", "instance", "profile", "revision", "pending_event", "pending_hash", "pending_revision", "pending_boot"}, []string{"boolean", "text", "uuid", "bigint", "text", "bytea", "bigint", "text"}, []bool{true, true, true, true, false, false, false, false}, []int16{1}, "guard_recovery_human_authority_state"},
		{"outcomes", []string{"instance", "event_id", "profile", "boot", "revision", "outcome", "envelope_hash", "evidence_hash"}, []string{"text", "text", "uuid", "text", "bigint", "text", "bytea", "bytea"}, []bool{true, true, true, true, true, true, true, true}, []int16{1, 2}, "guard_recovery_human_authority_outcome"},
	}
	for _, spec := range tables {
		checks := append([]string(nil), recoveryHumanPendingChecks[spec.name]...)
		if application && spec.name == "outcomes" {
			for i, check := range checks {
				if check == "(outcome = 'rejected'::text)" {
					checks[i] = "(outcome = ANY (ARRAY['rejected'::text, 'applied'::text]))"
				}
			}
		}
		if len(checks) < 8 {
			return errRecoveryJournalEvidence
		}
		// Compare exact constraint bytes with the same locale-independent order.
		var valid bool
		err := tx.QueryRow(ctx, `SELECT c.relkind='r' AND c.relpersistence='p' AND c.relowner=current_user::regrole
 AND c.relowner=(SELECT relowner FROM pg_catalog.pg_class WHERE oid='public.recovery_journal_intents'::regclass)
 AND c.relrowsecurity AND c.relforcerowsecurity
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute x CROSS JOIN LATERAL pg_catalog.aclexplode(x.attacl) a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND (SELECT array_agg(attname::text ORDER BY attnum)=$2::text[] AND array_agg(pg_catalog.format_type(atttypid,atttypmod) ORDER BY attnum)=$3::text[]
 AND array_agg(attnotnull ORDER BY attnum)=$4::boolean[]
 AND bool_and(attgenerated='' AND attidentity='' AND CASE WHEN $8::text='state' AND attnum=1 THEN atthasdef ELSE NOT atthasdef END)
 FROM pg_catalog.pg_attribute WHERE attrelid=c.oid AND attnum>0 AND NOT attisdropped)
 AND CASE WHEN $8::text='state' THEN
 (SELECT count(*)=1 AND bool_and(adnum=1 AND pg_catalog.pg_get_expr(adbin,adrelid)='true') FROM pg_catalog.pg_attrdef WHERE adrelid=c.oid)
 ELSE NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attrdef WHERE adrelid=c.oid) END
 AND (SELECT count(*)=1 AND bool_and(polname='authority_owner' AND polcmd='*' AND polpermissive AND polroles=ARRAY[0::oid]
 AND pg_catalog.pg_get_expr(polqual,polrelid)='true' AND pg_catalog.pg_get_expr(polwithcheck,polrelid)='true') FROM pg_catalog.pg_policy WHERE polrelid=c.oid)
 AND (SELECT count(*)=cardinality($5::text[]) AND bool_and(convalidated AND conenforced)
 AND array_agg(pg_catalog.pg_get_expr(conbin,conrelid) ORDER BY pg_catalog.pg_get_expr(conbin,conrelid) COLLATE "C") COLLATE "C"=
 (SELECT array_agg(expr ORDER BY expr COLLATE "C") FROM unnest($5::text[]) wanted(expr)) FROM pg_catalog.pg_constraint WHERE conrelid=c.oid AND contype='c')
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint WHERE (conrelid=c.oid AND contype NOT IN('p','c','n')) OR(confrelid=c.oid AND contype='f'))
 AND (SELECT count(*)=1 AND bool_and(k.conkey=$6::smallint[] AND k.convalidated AND k.conenforced AND NOT k.condeferrable
 AND i.indisvalid AND i.indisready AND i.indislive AND i.indisunique AND i.indisprimary AND i.indimmediate
 AND i.indnkeyatts=cardinality($6::smallint[]) AND i.indnatts=i.indnkeyatts AND i.indexprs IS NULL AND i.indpred IS NULL
 AND ic.relowner=c.relowner AND ic.relkind='i' AND ic.relpersistence='p' AND am.amname='btree'
 AND (SELECT bool_and(i.indcollation[(v.n-1)::integer]=a.attcollation AND i.indoption[(v.n-1)::integer]=0
 AND op.opcdefault AND op.opcintype=a.atttypid AND op.opcmethod=ic.relam)
 FROM unnest(i.indkey) WITH ORDINALITY v(attnum,n) JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid AND a.attnum=v.attnum
 JOIN pg_catalog.pg_opclass op ON op.oid=i.indclass[(v.n-1)::integer]))
 FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_index i ON i.indexrelid=k.conindid
 JOIN pg_catalog.pg_class ic ON ic.oid=i.indexrelid JOIN pg_catalog.pg_am am ON am.oid=ic.relam WHERE k.conrelid=c.oid AND k.contype='p')
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_rewrite WHERE ev_class=c.oid)
 AND (SELECT count(*)=2 AND bool_and(tgenabled='A' AND tgnargs=0 AND tgqual IS NULL AND cardinality(tgattr)=0 AND NOT tgdeferrable AND NOT tginitdeferred
 AND tgfoid=pg_catalog.to_regprocedure($7) AND ((tgtype=31 AND tgname=$9) OR(tgtype=34 AND tgname=$10)))
 FROM pg_catalog.pg_trigger WHERE tgrelid=c.oid AND NOT tgisinternal)
 FROM pg_catalog.pg_class c WHERE c.oid=pg_catalog.to_regclass($1)`,
			"public.recovery_human_authority_"+spec.name, spec.columns, spec.types, spec.required, checks, spec.keys, "public."+spec.guard+"()", spec.name,
			"human_authority_"+map[string]string{"state": "state", "outcomes": "outcome"}[spec.name]+"_no_rewrite",
			"human_authority_"+map[string]string{"state": "state", "outcomes": "outcome"}[spec.name]+"_no_truncate").Scan(&valid)
		if err != nil {
			return err
		}
		if !valid {
			return errRecoveryJournalEvidence
		}
	}
	for _, spec := range []struct {
		name, label string
		definer     bool
	}{
		{"guard_recovery_human_authority_state", "$state$", false},
		{"guard_recovery_human_authority_outcome", "$outcome$", false},
		{"require_recovery_human_authority_write", "$write$", true},
	} {
		body, err := membershipRecoveryFunctionBody(source, spec.label)
		if err != nil {
			return err
		}
		var valid bool
		err = tx.QueryRow(ctx, `SELECT p.proowner=current_user::regrole AND p.prosecdef=$2 AND p.prokind='f' AND NOT p.proisstrict
 AND NOT p.proretset AND NOT p.proleakproof AND p.provolatile='v' AND p.proparallel='u' AND p.prorettype='trigger'::regtype
 AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.proargtypes=''::oidvector
 AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND p.prosrc=$3
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
 FROM pg_catalog.pg_proc p WHERE p.oid=pg_catalog.to_regprocedure($1)`, "public."+spec.name+"()", spec.definer, body).Scan(&valid)
		if err != nil {
			return err
		}
		if !valid {
			return errRecoveryJournalEvidence
		}
	}
	var valid bool
	err = tx.QueryRow(ctx, `SELECT count(*)=8 AND bool_and(t.tgtype=62 AND t.tgenabled='A' AND NOT t.tgisinternal AND t.tgnargs=0
 AND t.tgqual IS NULL AND cardinality(t.tgattr)=0 AND NOT t.tgdeferrable AND NOT t.tginitdeferred
 AND t.tgfoid='public.require_recovery_human_authority_write()'::regprocedure)
 FROM pg_catalog.pg_trigger t WHERE t.tgname='recovery_human_authority_write'
 AND t.tgrelid=ANY(ARRAY['public.app_config'::regclass,'public.organizations'::regclass,'public.users'::regclass,'public.memberships'::regclass,
 'public.roles'::regclass,'public.settings'::regclass,'public.ldap_directories'::regclass,'public.sso_domains'::regclass])`).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errRecoveryJournalEvidence
	}
	return nil
}
