package app

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

//go:embed dlp_registry.sql
var dlpRegistrySQL string

func initializeDLPRegistry(ctx context.Context, tx pgx.Tx, role string) error {
	if err := initializeBoundedReadMigration(ctx, tx, dlpRegistrySQL); err != nil {
		return err
	}
	var admissionValid bool
	if err := tx.QueryRow(ctx, `SELECT bool_and(a.atttypid='xid8'::regtype AND a.attnotnull AND pg_get_expr(d.adbin,d.adrelid)='pg_current_xact_id()') AND count(*)=17
 FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE a.attname='admitted_xid' AND NOT a.attisdropped AND a.attrelid IN (
 SELECT 'public.dlp_registry'::regclass UNION ALL SELECT inhrelid FROM pg_inherits WHERE inhparent='public.dlp_registry'::regclass)`).Scan(&admissionValid); err != nil {
		return err
	} else if !admissionValid {
		return errors.New("DLP receipt transaction visibility has an incompatible definition")
	}
	for _, spec := range []struct {
		table         string
		hash, primary []string
	}{
		{"dlp_registry", []string{"organization_id", "id"}, []string{"organization_id", "id"}},
		{"dlp_event_registry", []string{"organization_id", "device_id", "event_id"}, []string{"organization_id", "device_id", "event_id", "policy_fingerprint"}},
	} {
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT p.partstrat='h'
 AND ARRAY(SELECT a.attname::text FROM unnest(p.partattrs) WITH ORDINALITY k(attnum,n) JOIN pg_attribute a ON a.attrelid=p.partrelid AND a.attnum=k.attnum ORDER BY k.n)=$2::text[]
 AND (SELECT count(*) FROM pg_inherits WHERE inhparent=p.partrelid)=16
 AND EXISTS(SELECT 1 FROM pg_constraint c WHERE c.conrelid=p.partrelid AND c.contype='p'
 AND ARRAY(SELECT a.attname::text FROM unnest(c.conkey) WITH ORDINALITY k(attnum,n) JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum ORDER BY k.n)=$3::text[])
 FROM pg_partitioned_table p WHERE p.partrelid=to_regclass($1)`, "public."+spec.table, spec.hash, spec.primary).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errors.New("DLP registry has an incompatible partition definition")
		}
		for n := 0; n < 16; n++ {
			name := fmt.Sprintf("%s_h%02d", spec.table, n)
			var bound string
			var safe bool
			if err := tx.QueryRow(ctx, `SELECT pg_get_expr(c.relpartbound,c.oid),c.relrowsecurity AND c.relforcerowsecurity AND c.relowner=current_user::regrole AND NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=c.oid)
 FROM pg_class c JOIN pg_inherits i ON i.inhrelid=c.oid WHERE c.oid=to_regclass($1) AND i.inhparent=to_regclass($2)`, "public."+name, "public."+spec.table).Scan(&bound, &safe); err != nil {
				return err
			}
			if !safe || bound != fmt.Sprintf("FOR VALUES WITH (modulus 16, remainder %d)", n) {
				return errors.New("DLP registry has an incompatible hash leaf")
			}
			if _, err := tx.Exec(ctx, `REVOKE ALL ON public.`+pgx.Identifier{name}.Sanitize()+` FROM `+role); err != nil {
				return err
			}
		}
	}
	_, err := tx.Exec(ctx, `REVOKE ALL ON public.dlp_registry,public.dlp_event_registry FROM `+role+`; REVOKE ALL ON FUNCTION public.register_dlp_decision() FROM `+role+`; GRANT EXECUTE ON FUNCTION public.retained_dlp_keys(uuid,uuid,uuid),public.retained_dlp_decisions(uuid,uuid,uuid),public.complete_retained_dlp_decisions(uuid,uuid,uuid,timestamptz) TO `+role)
	if err != nil {
		return err
	}
	if err := initializeDLPMatchReads(ctx, tx, role); err != nil {
		return err
	}
	return initializeEventAvailabilityReads(ctx, tx, role)
}
