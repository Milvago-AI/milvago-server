package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const identityBindingUntilIndex = "identity_binding_windows_until"

// Only one leaf is built per pass, outside a transaction. The five-minute DDL
// budget is independent of the unchanged five-second runtime SQL budget; an
// operator's tighter session limits always win. Restore the acquired session's
// settings and release private state before returning it to the pool. A failed
// cleanup closes the connection instead of leaking a lease or altered limits.
func prepareIdentityBindingUntilIndexBatch(ctx context.Context, pool *pgxpool.Pool) (pass conversationIndexPass, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, 305*time.Second)
	defer cancel()
	connection, err := pool.Acquire(ctx)
	if err != nil {
		return pass, err
	}
	conn := connection.Conn()
	var lockLimit, statementLimit, searchPath, applicationName string
	var settingsRead, held, contractCreated bool
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		var cleanupErr error
		if contractCreated {
			_, cleanupErr = conn.Exec(cleanup, `DROP TABLE pg_temp.milvago_binding_until_index_contract`)
		}
		if held && cleanupErr == nil {
			var released bool
			cleanupErr = conn.QueryRow(cleanup, `SELECT pg_advisory_unlock(hashtextextended('milvago/index-upgrade/identity_binding_windows_until',0))`).Scan(&released)
			if cleanupErr == nil && !released {
				cleanupErr = errors.New("identity binding index upgrade lease was lost")
			}
		}
		if settingsRead && cleanupErr == nil {
			_, cleanupErr = conn.Exec(cleanup, `SELECT set_config(b.name,b.value,false) FROM
 (VALUES('lock_timeout',$1::text),('statement_timeout',$2::text),('search_path',$3::text),('application_name',$4::text)) b(name,value)`, lockLimit, statementLimit, searchPath, applicationName)
		}
		if !settingsRead || cleanupErr != nil {
			_ = conn.Close(cleanup)
		}
		connection.Release()
		resultErr = errors.Join(resultErr, cleanupErr)
	}()
	defer func() {
		if conversationRetirementLockBusy(resultErr) {
			pass.Waiting, resultErr = true, nil
		}
	}()
	if err = conn.QueryRow(ctx, `SELECT current_setting('lock_timeout'),current_setting('statement_timeout'),current_setting('search_path'),current_setting('application_name')`).Scan(&lockLimit, &statementLimit, &searchPath, &applicationName); err != nil {
		return pass, err
	}
	settingsRead = true
	if _, err = conn.Exec(ctx, `SELECT set_config(b.name,least(coalesce(nullif(extract(epoch FROM current_setting(b.name)::interval)*1000,0),b.ms),b.ms)::bigint::text||'ms',false)
 FROM (VALUES('lock_timeout',500::bigint),('statement_timeout',300000::bigint)) b(name,ms);
 SET search_path=pg_catalog,pg_temp; SET application_name='milvago-index-upgrade'`); err != nil {
		return pass, err
	}
	if err = conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended('milvago/index-upgrade/identity_binding_windows_until',0))`).Scan(&held); err != nil {
		return pass, err
	}
	if !held {
		return conversationIndexPass{Waiting: true}, nil
	}
	var compatible bool
	if err = conn.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='p' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_partkeydef(c.oid)='HASH (organization_id, device_id)'
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM generate_series(0,15)n LEFT JOIN pg_class l
 ON l.oid=to_regclass('milvago_storage.identity_binding_windows_h'||lpad(n::text,2,'0'))
 LEFT JOIN pg_inherits h ON h.inhrelid=l.oid AND h.inhparent=c.oid
 WHERE l.oid IS NULL OR h.inhrelid IS NULL OR l.relowner<>current_user::regrole OR l.relkind<>'r'
 OR l.relpersistence<>'p' OR NOT l.relrowsecurity OR NOT l.relforcerowsecurity
 OR EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=l.oid)
 OR pg_get_expr(l.relpartbound,l.oid)<>format('FOR VALUES WITH (modulus 16, remainder %s)',n)
 OR EXISTS(SELECT 1 FROM aclexplode(coalesce(l.relacl,acldefault('r',l.relowner))) a WHERE a.grantee<>l.relowner)
 OR EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a WHERE x.attrelid=l.oid AND a.grantee<>l.relowner))
 FROM pg_class c WHERE c.oid=to_regclass('public.identity_binding_windows')`).Scan(&compatible); err != nil {
		return pass, err
	}
	if !compatible {
		return pass, errors.New("identity binding until index upgrade requires owned sixteen-way binding storage")
	}
	if _, err = conn.Exec(ctx, `CREATE TEMP TABLE milvago_binding_until_index_contract (LIKE public.identity_binding_windows)`); err != nil {
		return pass, err
	}
	contractCreated = true
	if _, err = conn.Exec(ctx, `CREATE INDEX milvago_binding_until_index_expected ON pg_temp.milvago_binding_until_index_contract(organization_id,until_at,device_id,bound_at)
 WHERE subject_present`); err != nil {
		return pass, err
	}
	var rootExists bool
	if err = conn.QueryRow(ctx, `SELECT to_regclass('public.identity_binding_windows_until') IS NOT NULL`).Scan(&rootExists); err != nil {
		return pass, err
	}
	if !rootExists {
		if _, err = conn.Exec(ctx, `CREATE INDEX identity_binding_windows_until ON ONLY public.identity_binding_windows(organization_id,until_at,device_id,bound_at)
 WHERE subject_present`); err != nil {
			return pass, err
		}
	}
	root, err := identityBindingUntilIndexState(ctx, conn, "public", identityBindingUntilIndex, "public.identity_binding_windows", true)
	if err != nil {
		return pass, err
	}
	if !root.live || !root.ready || root.parent != "" {
		return pass, errors.New("identity binding until parent index has incompatible lifecycle")
	}
	for n := 0; n < 16; n++ {
		leaf := fmt.Sprintf("identity_binding_windows_h%02d", n)
		var schema, name string
		err = conn.QueryRow(ctx, `SELECT ns.nspname,c.relname FROM pg_inherits h JOIN pg_index i ON i.indexrelid=h.inhrelid
 JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_namespace ns ON ns.oid=c.relnamespace
 WHERE h.inhparent='public.identity_binding_windows_until'::regclass AND i.indrelid=to_regclass($1)`, "milvago_storage."+leaf).Scan(&schema, &name)
		if err == nil {
			state, err := identityBindingUntilIndexState(ctx, conn, schema, name, "milvago_storage."+leaf, false)
			if err != nil {
				return pass, err
			}
			if !state.valid || !state.ready || !state.live || state.parent != "public."+identityBindingUntilIndex {
				return pass, errors.New("attached identity binding until index is incomplete")
			}
			continue
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return pass, err
		}
		name = fmt.Sprintf("%s_h%02d", identityBindingUntilIndex, n)
		qualified := pgx.Identifier{"milvago_storage", name}.Sanitize()
		state, err := identityBindingUntilIndexState(ctx, conn, "milvago_storage", name, "milvago_storage."+leaf, false)
		if errors.Is(err, pgx.ErrNoRows) {
			if _, err = conn.Exec(ctx, `CREATE INDEX CONCURRENTLY `+pgx.Identifier{name}.Sanitize()+` ON `+pgx.Identifier{"milvago_storage", leaf}.Sanitize()+`(organization_id,until_at,device_id,bound_at) WHERE subject_present`); err != nil {
				return pass, err
			}
			pass.Built = true
			state, err = identityBindingUntilIndexState(ctx, conn, "milvago_storage", name, "milvago_storage."+leaf, false)
		}
		if err != nil {
			return pass, err
		}
		if state.parent != "" {
			return pass, errors.New("identity binding until leaf index belongs to another parent")
		}
		if !state.valid || !state.ready || !state.live {
			if _, err = conn.Exec(ctx, `DROP INDEX CONCURRENTLY `+qualified); err != nil {
				return pass, err
			}
			pass.Repaired = true
			return pass, nil
		}
		if _, err = conn.Exec(ctx, `ALTER INDEX public.identity_binding_windows_until ATTACH PARTITION `+qualified); err != nil {
			return pass, err
		}
		pass.Attached = true
		return pass, nil
	}
	if !root.valid {
		return pass, errors.New("identity binding until index did not become valid after all leaf attachments")
	}
	pass.Ready = true
	return pass, nil
}

type identityBindingUntilIndexStatus struct {
	valid, ready, live bool
	parent             string
}

func identityBindingUntilIndexState(ctx context.Context, conn *pgx.Conn, schema, name, table string, partitioned bool) (state identityBindingUntilIndexStatus, resultErr error) {
	var compatible bool
	err := conn.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relpersistence='p'
 AND c.relkind=CASE WHEN $3 THEN 'I'::"char" ELSE 'i'::"char" END
 AND i.indrelid=to_regclass($2) AND am.amname='btree' AND NOT i.indisunique AND NOT i.indisexclusion AND NOT i.indisprimary
 AND i.indexprs IS NULL AND i.indnkeyatts=e.indnkeyatts AND i.indnatts=e.indnatts AND i.indclass=e.indclass
 AND i.indcollation=e.indcollation AND i.indoption=e.indoption
 AND pg_get_expr(i.indpred,i.indrelid) IS NOT DISTINCT FROM pg_get_expr(e.indpred,e.indrelid)
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n)
 JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','until_at','device_id','bound_at']::text[],
 i.indisvalid,i.indisready,i.indislive,coalesce((SELECT ns.nspname||'.'||p.relname FROM pg_inherits h
 JOIN pg_class p ON p.oid=h.inhparent JOIN pg_namespace ns ON ns.oid=p.relnamespace WHERE h.inhrelid=c.oid),'')
 FROM pg_class c JOIN pg_index i ON i.indexrelid=c.oid JOIN pg_am am ON am.oid=c.relam CROSS JOIN pg_index e
 WHERE c.oid=to_regclass($1) AND e.indexrelid='pg_temp.milvago_binding_until_index_expected'::regclass`, pgx.Identifier{schema, name}.Sanitize(), table, partitioned).Scan(&compatible, &state.valid, &state.ready, &state.live, &state.parent)
	if err != nil {
		return state, err
	}
	if !compatible {
		return state, errors.New("identity binding until index has incompatible owner, table, columns, ordering or predicate")
	}
	return state, nil
}
