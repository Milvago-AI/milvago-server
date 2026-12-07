package app

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

//go:embed audit_registry.sql
var auditRegistrySQL string

func initializeAuditRegistry(ctx context.Context, tx pgx.Tx, role string) error {
	if err := initializeBoundedReadMigration(ctx, tx, auditRegistrySQL); err != nil {
		return err
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT p.partstrat='h' AND p.partnatts=1
 AND ARRAY(SELECT a.attname::text FROM unnest(p.partattrs) WITH ORDINALITY k(attnum,n) JOIN pg_attribute a ON a.attrelid=p.partrelid AND a.attnum=k.attnum ORDER BY k.n)=ARRAY['id']
 AND (SELECT count(*) FROM pg_inherits WHERE inhparent=p.partrelid)=16
 AND EXISTS(SELECT 1 FROM pg_constraint c WHERE c.conrelid=p.partrelid AND c.contype='p'
 AND ARRAY(SELECT a.attname::text FROM unnest(c.conkey) WITH ORDINALITY k(attnum,n) JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum ORDER BY k.n)=ARRAY['id'])
 FROM pg_partitioned_table p WHERE p.partrelid='public.audit_registry'::regclass`).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("audit registry has an incompatible partition definition")
	}
	if err := tx.QueryRow(ctx, `SELECT bool_and(a.atttypid='xid8'::regtype AND a.attnotnull AND pg_get_expr(d.adbin,d.adrelid)='pg_current_xact_id()') AND count(*)=17
 FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE a.attname='admitted_xid' AND NOT a.attisdropped AND a.attrelid IN (
 SELECT 'public.audit_registry'::regclass UNION ALL SELECT inhrelid FROM pg_inherits WHERE inhparent='public.audit_registry'::regclass)`).Scan(&valid); err != nil {
		return err
	} else if !valid {
		return errors.New("audit receipt transaction visibility has an incompatible definition")
	}
	for n := 0; n < 16; n++ {
		name := fmt.Sprintf("audit_registry_h%02d", n)
		var bound string
		if err := tx.QueryRow(ctx, `SELECT pg_get_expr(c.relpartbound,c.oid) FROM pg_class c JOIN pg_inherits i ON i.inhrelid=c.oid WHERE c.oid=to_regclass($1) AND i.inhparent='public.audit_registry'::regclass`, "public."+name).Scan(&bound); err != nil {
			return err
		}
		if bound != fmt.Sprintf("FOR VALUES WITH (modulus 16, remainder %d)", n) {
			return errors.New("audit registry has an incompatible hash leaf")
		}
		if _, err := tx.Exec(ctx, `REVOKE ALL ON public.`+pgx.Identifier{name}.Sanitize()+` FROM `+role); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `REVOKE ALL ON public.audit_registry FROM `+role+`; REVOKE ALL ON FUNCTION public.register_audit_fact(),public.bind_privacy_audit_time() FROM `+role+`; GRANT EXECUTE ON FUNCTION public.retained_audit_time(uuid,uuid) TO `+role)
	return err
}
