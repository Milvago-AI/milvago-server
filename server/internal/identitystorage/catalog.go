package identitystorage

import "context"

// Inspect ownership before reading the marker: a same-named view or runtime-owned
// table must never be evaluated with the migration administrator's privileges.
func bindingCatalog(ctx context.Context, d *databaseConn) error {
	var valid bool
	err := d.conn.QueryRow(ctx, `SELECT
 n.nspowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=session_user)
 AND c.relowner=n.nspowner AND c.relkind='r' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND NOT c.relispartition
 AND c.reloptions IS NULL
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(n.nspacl,pg_catalog.acldefault('n',n.nspowner))) a WHERE a.grantee<>n.nspowner)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=c.oid AND attacl IS NOT NULL)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_trigger WHERE tgrelid=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_rewrite WHERE ev_class=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_policy WHERE polrelid=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
 AND (SELECT count(*) FROM pg_catalog.pg_class WHERE relnamespace=n.oid)=2
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc WHERE pronamespace=n.oid)
 FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_class c ON c.relnamespace=n.oid
 WHERE n.nspname='milvago_identity_storage' AND c.relname='binding'`).Scan(&valid)
	if err != nil || !valid {
		return ErrEvidence
	}
	// A transaction-local reference built from the same constant avoids accepting
	// merely similar checks, defaults, types or indexes after a schema alteration.
	tx, err := d.conn.Begin(ctx)
	if err != nil {
		return ErrDatabase
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `CREATE TEMP TABLE identity_binding_expected `+bindingDefinition+` ON COMMIT DROP`); err != nil {
		return ErrDatabase
	}
	err = tx.QueryRow(ctx, `WITH relations AS (
 SELECT 'milvago_identity_storage.binding'::regclass AS actual,'pg_temp.identity_binding_expected'::regclass AS expected
 ), signatures AS (
 SELECT id,
  (SELECT jsonb_agg(jsonb_build_array(a.attname,a.atttypid,a.atttypmod,a.attnotnull,a.attisdropped,a.attidentity,a.attgenerated,
    pg_catalog.pg_get_expr(v.adbin,v.adrelid)) ORDER BY a.attnum)
   FROM pg_catalog.pg_attribute a LEFT JOIN pg_catalog.pg_attrdef v ON v.adrelid=a.attrelid AND v.adnum=a.attnum
   WHERE a.attrelid=id AND a.attnum>0) AS columns,
  (SELECT jsonb_agg(jsonb_build_array(k.contype,k.convalidated,k.conenforced,k.condeferrable,k.condeferred,
    pg_catalog.pg_get_constraintdef(k.oid)) ORDER BY k.contype,pg_catalog.pg_get_constraintdef(k.oid))
   FROM pg_catalog.pg_constraint k WHERE k.conrelid=id) AS constraints,
  (SELECT jsonb_agg(jsonb_build_array(i.indisunique,i.indisprimary,i.indisvalid,i.indisready,i.indislive,
    i.indkey::text,i.indclass::text,i.indcollation::text,i.indoption::text,am.amname,
    pg_catalog.pg_get_expr(i.indexprs,i.indrelid),pg_catalog.pg_get_expr(i.indpred,i.indrelid)) ORDER BY i.indisprimary)
   FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class x ON x.oid=i.indexrelid JOIN pg_catalog.pg_am am ON am.oid=x.relam WHERE i.indrelid=id) AS indexes
 FROM relations CROSS JOIN LATERAL unnest(ARRAY[actual,expected]) id
 ) SELECT a.columns=b.columns AND a.constraints=b.constraints AND a.indexes=b.indexes
 FROM relations r JOIN signatures a ON a.id=r.actual JOIN signatures b ON b.id=r.expected`).Scan(&valid)
	if err != nil || !valid {
		return ErrEvidence
	}
	return nil
}
