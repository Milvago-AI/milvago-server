package app

import (
	"context"
)

// Captured from the pinned PostgreSQL 18 probe on the pre-implementation binary.
var recoveryBootAnchorChecks = []string{"(((((convert_from(head, 'UTF8'::name))::jsonb ->> 'v'::text))::integer = 1) IS TRUE)", "(((released_at >= to_timestamp((((convert_from(head, 'UTF8'::name))::jsonb ->> 'issued'::text))::double precision)) AND (released_at < to_timestamp((((convert_from(head, 'UTF8'::name))::jsonb ->> 'expires'::text))::double precision))) IS TRUE)", "((identity_verified_at <= released_at) AND (identity_verified_at >= (released_at - '00:00:05'::interval)))", "((octet_length(head) >= 2) AND (octet_length(head) <= 4096))", "((sequence = 0) = (record_hash = decode(repeat('0'::text, 64), 'hex'::text)))", "(NOT ((((convert_from(head, 'UTF8'::name))::jsonb ->> 'sequence'::text))::bigint IS DISTINCT FROM sequence))", "(NOT (((convert_from(head, 'UTF8'::name))::jsonb ->> 'hash'::text) IS DISTINCT FROM encode(record_hash, 'hex'::text)))", "(NOT (((convert_from(head, 'UTF8'::name))::jsonb ->> 'instance'::text) IS DISTINCT FROM instance))", "(boot <> repeat('0'::text, 32))", "(boot ~ '^[0-9a-f]{32}$'::text)", "(instance ~ '^[0-9a-f]{32}$'::text)", "(octet_length(record_hash) = 32)", "(sequence >= 0)", "isfinite(identity_verified_at)", "isfinite(released_at)"}

func validateRecoveryBootAnchorCatalog(ctx context.Context, db recoveryBootQueryer) error {
	// Compare exact constraint bytes with the same locale-independent order.
	var valid bool
	err := db.QueryRow(ctx, `SELECT c.relkind='r' AND c.relpersistence='p' AND c.relowner=(SELECT relowner FROM pg_catalog.pg_class WHERE oid='public.organizations'::regclass)
 AND c.relowner=(SELECT relowner FROM pg_catalog.pg_class WHERE oid='public.organizations'::regclass)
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
 AND (SELECT count(*)=1 AND bool_and(polname='anchor_owner' AND polcmd='*' AND polpermissive AND polroles=ARRAY[0::oid]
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
		"public.recovery_journal_boot_anchors", []string{"instance", "boot", "sequence", "record_hash", "head", "identity_verified_at", "released_at"},
		[]string{"text", "text", "bigint", "bytea", "bytea", "timestamp with time zone", "timestamp with time zone"},
		[]bool{true, true, true, true, true, true, true}, recoveryBootAnchorChecks, []int16{1, 2},
		"public.refuse_recovery_journal_boot_anchor_change()", "anchor", "recovery_boot_anchor_no_rewrite", "recovery_boot_anchor_no_truncate").Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errRecoveryBootProof
	}
	body, err := membershipRecoveryFunctionBody(recoveryBootAnchorsSQL, "$anchor$")
	if err != nil {
		return err
	}
	err = db.QueryRow(ctx, `SELECT p.proowner=(SELECT relowner FROM pg_catalog.pg_class WHERE oid='public.organizations'::regclass)
 AND NOT p.prosecdef AND p.prokind='f' AND NOT p.proisstrict AND NOT p.proretset AND NOT p.proleakproof
 AND p.provolatile='v' AND p.proparallel='u' AND p.prorettype='trigger'::regtype
 AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.proargtypes=''::oidvector
 AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND p.prosrc=$1
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
 AND (SELECT count(*)=1 FROM pg_catalog.pg_proc f WHERE f.pronamespace=p.pronamespace AND f.proname=p.proname)
 FROM pg_catalog.pg_proc p WHERE p.oid=pg_catalog.to_regprocedure('public.refuse_recovery_journal_boot_anchor_change()')`, body).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errRecoveryBootProof
	}
	return nil
}
