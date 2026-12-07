package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const conversationWorkIndex = "readmodel_work_conversation_device"

const identityErasureWorkIndex = "readmodel_work_erasure_age"

type readmodelWorkIndexSpec struct {
	name, table, columns, include, predicate string
	keys, included                           []string
}

// DDL uses only these closed profiles, never caller-supplied identifiers.
func readmodelWorkIndexDefinition(profile string) (readmodelWorkIndexSpec, error) {
	switch profile {
	case "content_expiry":
		return readmodelWorkIndexSpec{name: "readmodel_content_expiry", table: "readmodel_content_hours", columns: "organization_id,bucket_start,device_id", keys: []string{"organization_id", "bucket_start", "device_id"}}, nil
	case "discovery_current_due":
		return readmodelWorkIndexSpec{name: "readmodel_discovery_current_work_due", table: "readmodel_discovery_current_work", columns: "organization_id,available_at,queued_at,device_id,device_scoped,family,bucket_start", keys: []string{"organization_id", "available_at", "queued_at", "device_id", "device_scoped", "family", "bucket_start"}}, nil
	case "discovery_current_expiry":
		return readmodelWorkIndexSpec{name: "readmodel_discovery_current_expiry", table: "readmodel_discovery_current_buckets", columns: "organization_id,valid_until,device_id", keys: []string{"organization_id", "valid_until", "device_id"}, predicate: "valid_until IS NOT NULL"}, nil
	case "discovery_current_application":
		return readmodelWorkIndexSpec{name: "readmodel_discovery_current_application", table: "readmodel_discovery_current_rows", columns: "organization_id,application_id,device_id,scope", keys: []string{"organization_id", "application_id", "device_id", "scope"}, include: "observations,instances,first_seen,last_seen,executed,indication,installed,interface", included: []string{"observations", "instances", "first_seen", "last_seen", "executed", "indication", "installed", "interface"}}, nil

	case "conversation":
		return readmodelWorkIndexSpec{name: conversationWorkIndex, table: "readmodel_work", columns: "organization_id,device_id,bucket_start", predicate: "family='shadow' AND device_scoped AND (dirty_models&2)=2", keys: []string{"organization_id", "device_id", "bucket_start"}}, nil
	case "erasure":
		return readmodelWorkIndexSpec{name: identityErasureWorkIndex, table: "readmodel_work", columns: "organization_id,queued_at,device_id,bucket_start", predicate: "family='shadow' AND device_scoped AND dirty_models<>0", keys: []string{"organization_id", "queued_at", "device_id", "bucket_start"}}, nil
	case "conversation_age":
		return readmodelWorkIndexSpec{name: "readmodel_work_conversation_age", table: "readmodel_work", columns: "organization_id,queued_at,device_id,bucket_start", predicate: "family='shadow' AND device_scoped AND (dirty_models&2)=2", keys: []string{"organization_id", "queued_at", "device_id", "bucket_start"}}, nil
	case "conversation_day":
		return readmodelWorkIndexSpec{name: "readmodel_work_conversation_day", table: "readmodel_work", columns: "organization_id,bucket_start,device_id", predicate: "family='shadow' AND device_scoped AND (dirty_models&2)=2", keys: []string{"organization_id", "bucket_start", "device_id"}}, nil
	case "starts_minimum":
		return readmodelWorkIndexSpec{name: "readmodel_conversation_starts_key_time", table: "readmodel_conversation_starts", columns: "organization_id,device_id,source,tool,provider,initial_key,first_at,bucket_start", include: "has_messages", keys: []string{"organization_id", "device_id", "source", "tool", "provider", "initial_key", "first_at", "bucket_start"}, included: []string{"has_messages"}}, nil
	case "starts_retirement":
		return readmodelWorkIndexSpec{name: "readmodel_conversation_starts_retirement", table: "readmodel_conversation_starts", columns: "organization_id,bucket_start,device_id,source,tool,provider,initial_key", keys: []string{"organization_id", "bucket_start", "device_id", "source", "tool", "provider", "initial_key"}}, nil
	case "correlations_retirement":
		return readmodelWorkIndexSpec{name: "readmodel_conversation_correlations_retirement", table: "readmodel_conversation_correlations", columns: "organization_id,bucket_start,device_id,source,tool,provider,correlation_id", predicate: "source='browser' AND provider IN ('chatgpt.com','chat.openai.com')", keys: []string{"organization_id", "bucket_start", "device_id", "source", "tool", "provider", "correlation_id"}}, nil
	case "raw_members":
		return readmodelWorkIndexSpec{name: "readmodel_conversation_raw_members", table: "readmodel_conversation_raw", columns: "organization_id,device_id,source,tool,provider,normalized_key,first_at,initial_key", include: "head_count,message_head_count", predicate: "staged_generation IS NULL AND head_count>0", keys: []string{"organization_id", "device_id", "source", "tool", "provider", "normalized_key", "first_at", "initial_key"}, included: []string{"head_count", "message_head_count"}}, nil
	case "global_order":
		return readmodelWorkIndexSpec{name: "readmodel_conversation_global_order", table: "readmodel_conversation_global", columns: "organization_id,device_id,source,tool,provider,first_at,initial_key", include: "raw_count,message_raw_count", predicate: "staged_generation IS NULL AND message_raw_count>0", keys: []string{"organization_id", "device_id", "source", "tool", "provider", "first_at", "initial_key"}, included: []string{"raw_count", "message_raw_count"}}, nil
	case "raw_stage_members":
		return readmodelWorkIndexSpec{name: "readmodel_conversation_raw_stage_members", table: "readmodel_conversation_raw_stage", columns: "organization_id,device_id,source,tool,provider,generation,side,normalized_key,first_at,initial_key", include: "head_count,message_head_count", predicate: "head_count>0", keys: []string{"organization_id", "device_id", "source", "tool", "provider", "generation", "side", "normalized_key", "first_at", "initial_key"}, included: []string{"head_count", "message_head_count"}}, nil
	case "global_stage_order":
		return readmodelWorkIndexSpec{name: "readmodel_conversation_global_stage_order", table: "readmodel_conversation_global_stage", columns: "organization_id,device_id,source,tool,provider,generation,side,first_at,initial_key", include: "raw_count,message_raw_count", predicate: "message_raw_count>0", keys: []string{"organization_id", "device_id", "source", "tool", "provider", "generation", "side", "first_at", "initial_key"}, included: []string{"raw_count", "message_raw_count"}}, nil
	case "raw_cleanup":
		return readmodelWorkIndexSpec{name: "readmodel_conversation_raw_cleanup", table: "readmodel_conversation_raw", columns: "organization_id,staged_generation,device_id,source,tool,provider,initial_key", predicate: "staged_generation IS NOT NULL", keys: []string{"organization_id", "staged_generation", "device_id", "source", "tool", "provider", "initial_key"}}, nil
	case "global_cleanup":
		return readmodelWorkIndexSpec{name: "readmodel_conversation_global_cleanup", table: "readmodel_conversation_global", columns: "organization_id,staged_generation,device_id,source,tool,provider,initial_key", predicate: "staged_generation IS NOT NULL", keys: []string{"organization_id", "staged_generation", "device_id", "source", "tool", "provider", "initial_key"}}, nil
	case "health_provider_retirement":
		return readmodelWorkIndexSpec{name: "health_provider_observations_retirement", table: "health_provider_observations", columns: "organization_id,received_at,device_id,report_id,provider", keys: []string{"organization_id", "received_at", "device_id", "report_id", "provider"}}, nil
	case "health_provider_expiry":
		return readmodelWorkIndexSpec{name: "health_provider_observations_expiry", table: "health_provider_observations", columns: "organization_id,until_at,device_id,report_id,received_at,provider", keys: []string{"organization_id", "until_at", "device_id", "report_id", "received_at", "provider"}}, nil
	case "health_provider_transition":
		return readmodelWorkIndexSpec{name: "health_provider_observations_transition", table: "health_provider_observations", columns: "organization_id,transition_at,device_id,report_id,received_at,provider", keys: []string{"organization_id", "transition_at", "device_id", "report_id", "received_at", "provider"}}, nil
	case "health_provider_generation":
		return readmodelWorkIndexSpec{name: "health_provider_observations_generation", table: "health_provider_observations", columns: "organization_id,generation,device_id,report_id,received_at,provider", keys: []string{"organization_id", "generation", "device_id", "report_id", "received_at", "provider"}}, nil
	case "health_provider_history":
		return readmodelWorkIndexSpec{name: "health_provider_observations_history", table: "health_provider_observations", columns: "organization_id,window_end,device_id,report_id,received_at,provider",
			include: "window_start,expires_at,until_at,revision,navigations,network,dom,responses",
			keys:    []string{"organization_id", "window_end", "device_id", "report_id", "received_at", "provider"}, included: []string{"window_start", "expires_at", "until_at", "revision", "navigations", "network", "dom", "responses"}}, nil
	default:
		return readmodelWorkIndexSpec{}, errors.New("unsupported work index profile")
	}
}

func (s readmodelWorkIndexSpec) definition() string {
	definition := "(" + s.columns + ")"
	if s.include != "" {
		definition += " INCLUDE (" + s.include + ")"
	}
	if s.predicate != "" {
		definition += " WHERE " + s.predicate
	}
	return definition
}

func prepareConversationGlobalWorkIndexBatch(ctx context.Context, pool *pgxpool.Pool) (conversationIndexPass, error) {
	return prepareReadmodelWorkIndexBatch(ctx, pool, "conversation")
}
func prepareIdentityErasureWorkIndexBatch(ctx context.Context, pool *pgxpool.Pool) (conversationIndexPass, error) {
	return prepareReadmodelWorkIndexBatch(ctx, pool, "erasure")
}

type conversationIndexPass struct {
	Ready    bool
	Built    bool
	Attached bool
	Repaired bool
	Waiting  bool
}

// Only one leaf is built per pass, outside a transaction. The five-minute DDL
// budget is independent of the unchanged five-second runtime SQL budget; an
// operator's tighter session limits always win. Restore the acquired session's
// settings and release private state before returning it to the pool. A failed
// cleanup closes the connection instead of leaking a lease or altered limits.
func prepareReadmodelWorkIndexBatch(ctx context.Context, pool *pgxpool.Pool, profile string) (pass conversationIndexPass, resultErr error) {
	spec, err := readmodelWorkIndexDefinition(profile)
	if err != nil {
		return pass, err
	}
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
			_, cleanupErr = conn.Exec(cleanup, `DROP TABLE pg_temp.milvago_work_index_contract`)
		}
		if held && cleanupErr == nil {
			var released bool
			cleanupErr = conn.QueryRow(cleanup, `SELECT pg_advisory_unlock(hashtextextended('milvago/index-upgrade/'||$1,0))`, spec.name).Scan(&released)
			if cleanupErr == nil && !released {
				cleanupErr = errors.New("conversation index upgrade lease was lost")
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
	if err = conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended('milvago/index-upgrade/'||$1,0))`, spec.name).Scan(&held); err != nil {
		return pass, err
	}
	if !held {
		return conversationIndexPass{Waiting: true}, nil
	}
	var compatible bool
	if err = conn.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='p' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_partkeydef(c.oid)='HASH (organization_id, device_id)'
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM generate_series(0,15)n LEFT JOIN pg_class l
 ON l.oid=to_regclass('milvago_storage.'||$2::text||'_h'||lpad(n::text,2,'0'))
 LEFT JOIN pg_inherits h ON h.inhrelid=l.oid AND h.inhparent=c.oid
 WHERE l.oid IS NULL OR h.inhrelid IS NULL OR l.relowner<>current_user::regrole OR l.relkind<>'r'
 OR l.relpersistence<>'p' OR NOT l.relrowsecurity OR NOT l.relforcerowsecurity
 OR pg_get_expr(l.relpartbound,l.oid)<>format('FOR VALUES WITH (modulus 16, remainder %s)',n))
 FROM pg_class c WHERE c.oid=to_regclass($1)`, "public."+spec.table, spec.table).Scan(&compatible); err != nil {
		return pass, err
	}
	if !compatible {
		return pass, errors.New("conversation work index upgrade requires owned sixteen-way work storage")
	}
	if _, err = conn.Exec(ctx, `CREATE TEMP TABLE milvago_work_index_contract (LIKE `+pgx.Identifier{"public", spec.table}.Sanitize()+`)`); err != nil {
		return pass, err
	}
	contractCreated = true
	if _, err = conn.Exec(ctx, `CREATE INDEX milvago_work_index_expected ON pg_temp.milvago_work_index_contract`+spec.definition()); err != nil {
		return pass, err
	}
	var rootExists bool
	if err = conn.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, "public."+spec.name).Scan(&rootExists); err != nil {
		return pass, err
	}
	if !rootExists {
		if _, err = conn.Exec(ctx, `CREATE INDEX `+pgx.Identifier{spec.name}.Sanitize()+` ON ONLY `+pgx.Identifier{"public", spec.table}.Sanitize()+spec.definition()); err != nil {
			return pass, err
		}
	}
	root, err := conversationWorkIndexState(ctx, conn, "public", spec.name, "public."+spec.table, true, spec)
	if err != nil {
		return pass, err
	}
	if !root.live || !root.ready || root.parent != "" {
		return pass, errors.New("conversation work parent index has incompatible lifecycle")
	}
	for n := 0; n < 16; n++ {
		leaf := fmt.Sprintf("%s_h%02d", spec.table, n)
		var schema, name string
		err = conn.QueryRow(ctx, `SELECT ns.nspname,c.relname FROM pg_inherits h JOIN pg_index i ON i.indexrelid=h.inhrelid
 JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_namespace ns ON ns.oid=c.relnamespace
 WHERE h.inhparent=to_regclass($2) AND i.indrelid=to_regclass($1)`, "milvago_storage."+leaf, "public."+spec.name).Scan(&schema, &name)
		if err == nil {
			state, err := conversationWorkIndexState(ctx, conn, schema, name, "milvago_storage."+leaf, false, spec)
			if err != nil {
				return pass, err
			}
			if !state.valid || !state.ready || !state.live || state.parent != "public."+spec.name {
				return pass, errors.New("attached conversation work index is incomplete")
			}
			continue
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return pass, err
		}
		name = fmt.Sprintf("%s_h%02d", spec.name, n)
		qualified := pgx.Identifier{"milvago_storage", name}.Sanitize()
		state, err := conversationWorkIndexState(ctx, conn, "milvago_storage", name, "milvago_storage."+leaf, false, spec)
		if errors.Is(err, pgx.ErrNoRows) {
			if _, err = conn.Exec(ctx, `CREATE INDEX CONCURRENTLY `+pgx.Identifier{name}.Sanitize()+` ON `+pgx.Identifier{"milvago_storage", leaf}.Sanitize()+spec.definition()); err != nil {
				return pass, err
			}
			pass.Built = true
			state, err = conversationWorkIndexState(ctx, conn, "milvago_storage", name, "milvago_storage."+leaf, false, spec)
		}
		if err != nil {
			return pass, err
		}
		if state.parent != "" {
			return pass, errors.New("conversation work leaf index belongs to another parent")
		}
		if !state.valid || !state.ready || !state.live {
			if _, err = conn.Exec(ctx, `DROP INDEX CONCURRENTLY `+qualified); err != nil {
				return pass, err
			}
			pass.Repaired = true
			return pass, nil
		}
		if _, err = conn.Exec(ctx, `ALTER INDEX `+pgx.Identifier{"public", spec.name}.Sanitize()+` ATTACH PARTITION `+qualified); err != nil {
			return pass, err
		}
		pass.Attached = true
		return pass, nil
	}
	if !root.valid {
		return pass, errors.New("conversation work index did not become valid after all leaf attachments")
	}
	pass.Ready = true
	return pass, nil
}

type conversationWorkIndexStatus struct {
	valid, ready, live bool
	parent             string
}

func conversationWorkIndexState(ctx context.Context, conn *pgx.Conn, schema, name, table string, partitioned bool, spec readmodelWorkIndexSpec) (state conversationWorkIndexStatus, resultErr error) {
	var compatible bool
	err := conn.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relpersistence='p'
 AND c.relkind=CASE WHEN $3 THEN 'I'::"char" ELSE 'i'::"char" END
 AND i.indrelid=to_regclass($2) AND am.amname='btree' AND NOT i.indisunique AND NOT i.indisexclusion AND NOT i.indisprimary
 AND i.indexprs IS NULL AND i.indnkeyatts=e.indnkeyatts AND i.indnatts=e.indnatts AND i.indclass=e.indclass
 AND i.indcollation=e.indcollation AND i.indoption=e.indoption
 AND pg_get_expr(i.indpred,i.indrelid) IS NOT DISTINCT FROM pg_get_expr(e.indpred,e.indrelid)
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n)
 JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=p.attnum ORDER BY p.n)=$4::text[],
 i.indisvalid,i.indisready,i.indislive,coalesce((SELECT ns.nspname||'.'||p.relname FROM pg_inherits h
 JOIN pg_class p ON p.oid=h.inhparent JOIN pg_namespace ns ON ns.oid=p.relnamespace WHERE h.inhrelid=c.oid),'')
 FROM pg_class c JOIN pg_index i ON i.indexrelid=c.oid JOIN pg_am am ON am.oid=c.relam CROSS JOIN pg_index e
 WHERE c.oid=to_regclass($1) AND e.indexrelid='pg_temp.milvago_work_index_expected'::regclass`, pgx.Identifier{schema, name}.Sanitize(), table, partitioned, append(append([]string{}, spec.keys...), spec.included...)).Scan(&compatible, &state.valid, &state.ready, &state.live, &state.parent)
	if err != nil {
		return state, err
	}
	if !compatible {
		return state, errors.New("conversation work index has incompatible owner, table, columns, ordering or predicate")
	}
	return state, nil
}
