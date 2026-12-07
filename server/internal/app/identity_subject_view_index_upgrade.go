package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const identitySubjectViewIndex = "subject_views_subject_lookup"

// Only one leaf is built per pass, outside a transaction. The five-minute DDL
// budget is independent of the unchanged five-second runtime SQL budget; an
// operator's tighter session limits always win. Restore the acquired session's
// settings and release private state before returning it to the pool. A failed
// cleanup closes the connection instead of leaking a lease or altered limits.
func prepareIdentitySubjectViewIndexBatch(ctx context.Context, pool *pgxpool.Pool) (pass conversationIndexPass, resultErr error) {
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
			_, cleanupErr = conn.Exec(cleanup, `DROP TABLE pg_temp.milvago_subject_view_index_contract`)
		}
		if held && cleanupErr == nil {
			var released bool
			cleanupErr = conn.QueryRow(cleanup, `SELECT pg_advisory_unlock(hashtextextended('milvago/index-upgrade/subject_views_subject_lookup',0))`).Scan(&released)
			if cleanupErr == nil && !released {
				cleanupErr = errors.New("subject view index upgrade lease was lost")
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
	if err = conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended('milvago/index-upgrade/subject_views_subject_lookup',0))`).Scan(&held); err != nil {
		return pass, err
	}
	if !held {
		return conversationIndexPass{Waiting: true}, nil
	}
	var compatible bool
	if err = conn.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND NOT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid)
 FROM pg_class c WHERE c.oid=to_regclass('public.subject_views')`).Scan(&compatible); err != nil {
		return pass, err
	}
	if !compatible {
		return pass, errors.New("subject view index preparation requires owned tenant storage")
	}
	if _, err = conn.Exec(ctx, `CREATE TEMP TABLE milvago_subject_view_index_contract (LIKE public.subject_views)`); err != nil {
		return pass, err
	}
	contractCreated = true
	if _, err = conn.Exec(ctx, `CREATE INDEX milvago_subject_view_index_expected ON pg_temp.milvago_subject_view_index_contract(organization_id,subject)`); err != nil {
		return pass, err
	}
	state, err := identitySubjectViewIndexState(ctx, conn)
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err = conn.Exec(ctx, `CREATE INDEX CONCURRENTLY subject_views_subject_lookup ON public.subject_views(organization_id,subject)`); err != nil {
			return pass, err
		}
		pass.Built = true
		state, err = identitySubjectViewIndexState(ctx, conn)
	}
	if err != nil {
		return pass, err
	}
	if state.parent != "" {
		return pass, errors.New("subject view index belongs to another parent")
	}
	if !state.valid || !state.ready || !state.live {
		if _, err = conn.Exec(ctx, `DROP INDEX CONCURRENTLY public.subject_views_subject_lookup`); err != nil {
			return pass, err
		}
		pass.Repaired = true
		return pass, nil
	}
	pass.Ready = true
	return pass, nil
}
func identitySubjectViewIndexState(ctx context.Context, conn *pgx.Conn) (state identityBindingUntilIndexStatus, resultErr error) {
	var compatible bool
	err := conn.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relpersistence='p'
 AND c.relkind='i'::"char"
 AND i.indrelid='public.subject_views'::regclass AND am.amname='btree' AND NOT i.indisunique AND NOT i.indisexclusion AND NOT i.indisprimary
 AND i.indexprs IS NULL AND i.indnkeyatts=e.indnkeyatts AND i.indnatts=e.indnatts AND i.indclass=e.indclass
 AND i.indcollation=e.indcollation AND i.indoption=e.indoption
 AND pg_get_expr(i.indpred,i.indrelid) IS NOT DISTINCT FROM pg_get_expr(e.indpred,e.indrelid)
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n)
 JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','subject']::text[],
 i.indisvalid,i.indisready,i.indislive,coalesce((SELECT ns.nspname||'.'||p.relname FROM pg_inherits h
 JOIN pg_class p ON p.oid=h.inhparent JOIN pg_namespace ns ON ns.oid=p.relnamespace WHERE h.inhrelid=c.oid),'')
 FROM pg_class c JOIN pg_index i ON i.indexrelid=c.oid JOIN pg_am am ON am.oid=c.relam CROSS JOIN pg_index e
 WHERE c.oid=to_regclass($1) AND e.indexrelid='pg_temp.milvago_subject_view_index_expected'::regclass`, "public.subject_views_subject_lookup").Scan(&compatible, &state.valid, &state.ready, &state.live, &state.parent)
	if err != nil {
		return state, err
	}
	if !compatible {
		return state, errors.New("subject view index has incompatible owner, table, columns, ordering or predicate")
	}
	return state, nil
}
