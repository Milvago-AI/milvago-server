package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Legacy business rows follow their owning organization or device. Private
// receipts and staging stores own their cleanup protocol and must keep their
// declared constraints, even when the ordinary schema migration runs again.
func migrateRuntimeOwnedCascades(ctx context.Context, tx pgx.Tx, runtimeRole string) error {
	if tx == nil || runtimeRole == "" {
		return errors.New("cascade migration runtime is unavailable")
	}
	rows, err := tx.Query(ctx, `SELECT con.conname,cl.relname,rf.relname,
 ARRAY(SELECT a.attname::text FROM unnest(con.conkey) WITH ORDINALITY k(n,ord)
 JOIN pg_attribute a ON a.attrelid=con.conrelid AND a.attnum=k.n ORDER BY k.ord),
 ARRAY(SELECT a.attname::text FROM unnest(con.confkey) WITH ORDINALITY k(n,ord)
 JOIN pg_attribute a ON a.attrelid=con.confrelid AND a.attnum=k.n ORDER BY k.ord),
 con.confmatchtype::text,con.confupdtype::text,con.condeferrable,con.condeferred,con.convalidated
 FROM pg_constraint con JOIN pg_class cl ON cl.oid=con.conrelid JOIN pg_class rf ON rf.oid=con.confrelid
 WHERE con.contype='f' AND con.conparentid=0 AND con.coninhcount=0 AND con.conenforced AND NOT con.conperiod
 AND cl.relnamespace='public'::regnamespace
 AND rf.relnamespace='public'::regnamespace AND rf.relname<>'users'
 AND NOT (cl.relname='organizations' AND rf.relname='organizations')
 AND (cardinality(con.conkey)=1 OR con.confrelid='public.devices'::regclass)
 AND con.confdeltype<>'c' AND has_table_privilege($1,cl.oid,'DELETE')
 ORDER BY cl.relname,con.conname LIMIT 513`, runtimeRole)
	if err != nil {
		return err
	}
	type foreignKey struct {
		name, table, parent, match, update string
		columns, references                []string
		deferrable, deferred, validated    bool
	}
	keys := []foreignKey{}
	for rows.Next() {
		var key foreignKey
		if err = rows.Scan(&key.name, &key.table, &key.parent, &key.columns, &key.references, &key.match, &key.update, &key.deferrable, &key.deferred, &key.validated); err != nil {
			break
		}
		keys = append(keys, key)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return err
	}
	if len(keys) > 512 {
		return errors.New("cascade migration exceeds its constraint limit")
	}
	identifiers := func(values []string) string {
		quoted := make([]string, len(values))
		for i, value := range values {
			quoted[i] = pgx.Identifier{value}.Sanitize()
		}
		return strings.Join(quoted, ",")
	}
	for _, key := range keys {
		match := map[string]string{"s": "SIMPLE", "f": "FULL"}[key.match]
		update := map[string]string{"a": "NO ACTION", "r": "RESTRICT", "c": "CASCADE", "n": "SET NULL", "d": "SET DEFAULT"}[key.update]
		if len(key.columns) == 0 || len(key.columns) != len(key.references) || match == "" || update == "" {
			return errors.New("cascade migration has an unsupported foreign key")
		}
		table, name := pgx.Identifier{"public", key.table}.Sanitize(), pgx.Identifier{key.name}.Sanitize()
		definition := fmt.Sprintf("FOREIGN KEY (%s) REFERENCES %s (%s) MATCH %s ON UPDATE %s ON DELETE CASCADE",
			identifiers(key.columns), pgx.Identifier{"public", key.parent}.Sanitize(), identifiers(key.references), match, update)
		if key.deferrable {
			definition += " DEFERRABLE INITIALLY "
			if key.deferred {
				definition += "DEFERRED"
			} else {
				definition += "IMMEDIATE"
			}
		}
		if !key.validated {
			definition += " NOT VALID"
		}
		if _, err = tx.Exec(ctx, "ALTER TABLE "+table+" DROP CONSTRAINT "+name+", ADD CONSTRAINT "+name+" "+definition); err != nil {
			return err
		}
	}
	return nil
}
