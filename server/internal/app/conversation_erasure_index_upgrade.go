package app

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const conversationErasureSourceIndex = "shadow_events_erasure"

func readmodelSourceIndexDefinition(profile string) (readmodelWorkIndexSpec, error) {
	spec := readmodelWorkIndexSpec{table: "shadow_events", predicate: "detector='presence'"}
	switch profile {
	case "content_envelope":
		spec.table, spec.name, spec.columns, spec.predicate = "shadow_content", "shadow_content_envelope_device_time", "organization_id,device_id,event_occurred_at", ""
	case "audit_update_report":
		spec.table, spec.name, spec.columns, spec.predicate = "audit", "audit_update_report_actor_time", "organization_id,actor,occurred_at", "action='update.report' AND octet_length(actor)<=800"
	case "legacy_overview":
		spec.table, spec.name, spec.columns, spec.include, spec.predicate = "events", "events_overview_device_time", "organization_id,device_id,occurred_at", "provider,action", ""
	case "shadow_overview":
		spec.name, spec.columns, spec.include, spec.predicate = "shadow_events_overview_device_time", "organization_id,device_id,occurred_at", "provider,action,kind", "source='browser' AND octet_length(provider)<=800 AND (kind='navigation' OR (kind='prompt' AND (characters>0 OR correlation_id='')))"
	case "attachment_text":
		spec.name, spec.columns, spec.predicate = "shadow_events_attachment_text", "organization_id,device_id,correlation_id", "kind='prompt' AND characters>0 AND correlation_id<>'' AND octet_length(correlation_id)<=800"
	case "erasure":
		spec.name, spec.columns, spec.predicate = conversationErasureSourceIndex, "organization_id,collaborator_id,device_id,occurred_at,id", "collaborator_id IS NOT NULL"
	case "presence_device":
		spec.name, spec.columns = "shadow_events_presence_device_time", "organization_id,device_id,occurred_at"
	case "presence_cover":
		spec.name, spec.columns, spec.include = "shadow_events_presence_cover", "organization_id,provider,device_id,user_key", "action,occurred_at,id"
	case "presence_expiry":
		spec.name, spec.columns, spec.include = "shadow_events_presence_expiry", "organization_id,occurred_at", "device_id,id,provider,action"
	case "presence_first":
		spec.name, spec.columns, spec.include = "shadow_events_presence_first", "organization_id,provider,occurred_at", "device_id,id"
	case "inventory_web_history":
		spec.name, spec.columns = "shadow_events_presence_history_order", "organization_id,occurred_at,id,device_id"
	case "health_history":
		spec.table, spec.name, spec.columns, spec.predicate = "detector_health", "detector_health_history_order", "organization_id,received_at,id,device_id", ""
	case "dlp_history":
		spec.table, spec.name, spec.columns, spec.predicate = "dlp_decisions", "dlp_decisions_history_order", "organization_id,occurred_at,id", ""
	case "conversation_context":
		spec.name, spec.columns, spec.include, spec.predicate = "shadow_events_conversation_scope_headers", "organization_id,device_id,source,tool,provider,occurred_at,id", "kind,conversation_id,correlation_id,characters,collaborator_id", "NOT(kind='navigation' AND conversation_id='' AND correlation_id='')"
	case "conversation_device_time":
		// Dirty-hour correction knows a device and time range, while tool and
		// provider remain unconstrained. Keep the range next to the device key.
		spec.name, spec.columns, spec.include, spec.predicate = "shadow_events_conversation_device_time", "organization_id,device_id,occurred_at", "source,tool,provider,kind,characters,conversation_id,correlation_id", "source IN ('browser','native') AND NOT(kind='navigation' AND conversation_id='' AND correlation_id='')"
	case "dlp_link_decision":
		spec.table, spec.name, spec.columns, spec.predicate = "dlp_event_links", "dlp_event_links_decision_lookup", "id,organization_id", ""
	case "conversation_dlp_links":
		spec.table, spec.name, spec.columns, spec.predicate = "dlp_event_links", "dlp_event_links_history_order", "organization_id,event_occurred_at,device_id,event_id,id,occurred_at", ""
	case "health_device":
		spec.table, spec.name, spec.columns, spec.include, spec.predicate = "detector_health", "detector_health_device_received", "organization_id,device_id,received_at", "expires_at", ""
	case "health_candidate_report":
		spec.table, spec.name, spec.columns, spec.predicate = "detector_candidate_observations", "detector_candidate_observations_report_fk", "organization_id,device_id,report_id,received_at", ""
	case "health_domain":
		spec.table, spec.name, spec.columns, spec.include, spec.predicate = "detector_candidate_observations", "detector_candidate_observations_domain_received", "organization_id,domain,received_at,device_id", "observations,window_end,report_id", ""
	case "health_provider_source":
		spec.table, spec.name, spec.columns, spec.include, spec.predicate = "detector_health", "detector_health_provider_window", "organization_id,window_end,device_id,id,received_at", "expires_at", "payload ? 'providers' AND (payload->'providers') NOT IN ('[]'::jsonb,'null'::jsonb)"
	default:
		return spec, errors.New("unsupported source index profile")
	}
	spec.keys = strings.Split(spec.columns, ",")
	if spec.include != "" {
		spec.included = strings.Split(spec.include, ",")
	}
	return spec, nil
}

// Only one leaf is built per pass, outside a transaction. The five-minute DDL
// budget is independent of the unchanged five-second runtime SQL budget; an
// operator's tighter session limits always win. Restore the acquired session's
// settings and release private state before returning it to the pool. A failed
// cleanup closes the connection instead of leaking a lease or altered limits.
func prepareConversationErasureSourceIndexBatch(ctx context.Context, pool *pgxpool.Pool) (pass conversationIndexPass, resultErr error) {
	return prepareReadmodelSourceIndexBatch(ctx, pool, "erasure")
}

func prepareReadmodelSourceIndexBatch(ctx context.Context, pool *pgxpool.Pool, profile string) (pass conversationIndexPass, resultErr error) {
	return prepareReadmodelSourceIndexBatchLimit(ctx, pool, profile, 1)
}

const productionSourceIndexLeafBatch = 32

func prepareProductionReadmodelSourceIndexBatch(ctx context.Context, pool *pgxpool.Pool, profile string) (conversationIndexPass, error) {
	return prepareReadmodelSourceIndexBatchLimit(ctx, pool, profile, productionSourceIndexLeafBatch)
}

func prepareReadmodelSourceIndexBatchLimit(ctx context.Context, pool *pgxpool.Pool, profile string, limit int) (pass conversationIndexPass, resultErr error) {
	if limit < 1 || limit > productionSourceIndexLeafBatch {
		return pass, errors.New("invalid source index leaf batch limit")
	}
	spec, err := readmodelSourceIndexDefinition(profile)
	if err != nil {
		return pass, err
	}
	atColumn := "occurred_at"
	if spec.table == "shadow_content" {
		atColumn = "event_occurred_at"
	}
	if spec.table == "detector_health" || spec.table == "detector_candidate_observations" {
		atColumn = "received_at"
	}
	qualifiedRoot := pgx.Identifier{"public", spec.table}.Sanitize()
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
			_, cleanupErr = conn.Exec(cleanup, `DROP TABLE pg_temp.milvago_erasure_index_contract`)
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
	if spec.table == "dlp_event_links" {
		if err = requireHistoricalConversationDLPLinks(ctx, conn); err != nil {
			return pass, err
		}
		compatible = true
	} else if err = conn.QueryRow(ctx, `SELECT (c.relowner=current_user::regrole AND c.relkind='p' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_partkeydef(c.oid)=$2
 AND (SELECT count(*) BETWEEN 1 AND 4097 FROM pg_inherits WHERE inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_inherits h JOIN pg_class l ON l.oid=h.inhrelid JOIN pg_namespace n ON n.oid=l.relnamespace
 CROSS JOIN LATERAL (SELECT pg_get_expr(l.relpartbound,l.oid) definition) d
 CROSS JOIN LATERAL (SELECT regexp_match(d.definition,'^FOR VALUES FROM \(''([^'']+)''\) TO \(''([^'']+)''\)$') edge) b
 WHERE h.inhparent=c.oid AND (n.nspname='milvago_storage' AND l.relowner=current_user::regrole AND l.relkind='r'
 AND l.relpersistence='p' AND l.relrowsecurity AND l.relforcerowsecurity
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(l.relacl,acldefault('r',l.relowner))) a WHERE a.grantee<>l.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a WHERE x.attrelid=l.oid AND a.grantee<>l.relowner)
 AND CASE WHEN d.definition='DEFAULT' THEN l.relname=$3||'_overflow'
 AND EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=l.oid AND t.tgname='reject_unprepared_partition' AND NOT t.tgisinternal
 AND t.tgenabled IN('O','A') AND t.tgfoid='public.reject_unprepared_partition()'::regprocedure)
 ELSE b.edge IS NOT NULL AND isfinite((b.edge[1])::timestamptz) AND isfinite((b.edge[2])::timestamptz)
 AND CASE WHEN $4::boolean THEN
 (b.edge[1])::timestamptz=date_trunc('month',(b.edge[1])::timestamptz,'UTC')
 AND (b.edge[2])::timestamptz=(((b.edge[1])::timestamptz AT TIME ZONE 'UTC')+interval '1 month') AT TIME ZONE 'UTC'
 AND l.relname=$3||'_m'||to_char((b.edge[1])::timestamptz AT TIME ZONE 'UTC','YYYYMM')
 ELSE (b.edge[1])::timestamptz=date_trunc('day',(b.edge[1])::timestamptz,'UTC')
 AND (b.edge[2])::timestamptz=(b.edge[1])::timestamptz+interval '24 hours'
 AND l.relname=$3||'_d'||to_char((b.edge[1])::timestamptz AT TIME ZONE 'UTC','YYYYMMDD') END END) IS NOT TRUE)) IS TRUE
 FROM pg_class c WHERE c.oid=to_regclass($1)`, "public."+spec.table, "RANGE ("+atColumn+")", spec.table, spec.table == "audit").Scan(&compatible); err != nil {
		return pass, err
	}
	if !compatible {
		return pass, errors.New("source index upgrade requires owned native fact storage")
	}
	if _, err = conn.Exec(ctx, `CREATE TEMP TABLE milvago_erasure_index_contract (LIKE `+qualifiedRoot+`)`); err != nil {
		return pass, err
	}
	contractCreated = true
	if _, err = conn.Exec(ctx, `CREATE INDEX milvago_erasure_index_expected ON pg_temp.milvago_erasure_index_contract`+spec.definition()); err != nil {
		return pass, err
	}
	var rootExists bool
	if err = conn.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, "public."+spec.name).Scan(&rootExists); err != nil {
		return pass, err
	}
	if !rootExists {
		if _, err = conn.Exec(ctx, `CREATE INDEX `+pgx.Identifier{spec.name}.Sanitize()+` ON ONLY `+qualifiedRoot+spec.definition()); err != nil {
			return pass, err
		}
	}
	root, err := readmodelSourceIndexState(ctx, conn, "public", spec.name, "public."+spec.table, true, spec)
	if err != nil {
		return pass, err
	}
	if !root.live || !root.ready || root.parent != "" {
		return pass, errors.New("conversation erasure source parent index has incompatible lifecycle")
	}
	rows, err := conn.Query(ctx, `SELECT c.relname FROM pg_inherits h JOIN pg_class c ON c.oid=h.inhrelid
 WHERE h.inhparent=to_regclass($1) ORDER BY c.relname LIMIT 4098`, "public."+spec.table)
	if err != nil {
		return pass, err
	}
	leaves, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return pass, err
	}
	if len(leaves) < 1 || len(leaves) > 4097 {
		return pass, errors.New("erasure index native calendar changed beyond its bound")
	}
	attached, err := readmodelAttachedSourceIndexes(ctx, conn, spec)
	if err != nil {
		return pass, err
	}
	completed := 0
	for _, leaf := range leaves {
		if attached[leaf] {
			continue
		}
		name := spec.name + "_" + strings.TrimPrefix(leaf, spec.table+"_")
		if profile == "erasure" {
			name = "shadow_erasure_" + strings.TrimPrefix(leaf, "shadow_events_")
		}
		qualified := pgx.Identifier{"milvago_storage", name}.Sanitize()
		state, err := readmodelSourceIndexState(ctx, conn, "milvago_storage", name, "milvago_storage."+leaf, false, spec)
		if errors.Is(err, pgx.ErrNoRows) {
			if _, err = conn.Exec(ctx, `CREATE INDEX CONCURRENTLY `+pgx.Identifier{name}.Sanitize()+` ON `+pgx.Identifier{"milvago_storage", leaf}.Sanitize()+spec.definition()); err != nil {
				return pass, err
			}
			pass.Built = true
			state, err = readmodelSourceIndexState(ctx, conn, "milvago_storage", name, "milvago_storage."+leaf, false, spec)
		}
		if err != nil {
			return pass, err
		}
		if state.parent != "" {
			return pass, errors.New("conversation erasure source leaf index belongs to another parent")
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
		completed++
		if completed == limit {
			return pass, nil
		}
	}
	// Re-read the root and all attached definitions in the next pass before
	// announcing readiness; the root snapshot predates this pass's attachments.
	if pass.Attached {
		return pass, nil
	}
	if !root.valid {
		return pass, errors.New("conversation erasure source index did not become valid after all leaf attachments")
	}
	pass.Ready = true
	return pass, nil
}

type conversationErasureSourceIndexStatus struct {
	valid, ready, live bool
	parent             string
}

// Checking every attached leaf in one catalogue query avoids a growing prefix
// of round trips before each concurrent build on multi-year daily calendars.
func readmodelAttachedSourceIndexes(ctx context.Context, conn *pgx.Conn, spec readmodelWorkIndexSpec) (map[string]bool, error) {
	rows, err := conn.Query(ctx, `SELECT leaf.relname,(`+readmodelSourceIndexShapeSQL+`
 AND leafns.nspname='milvago_storage'
 AND EXISTS(SELECT 1 FROM pg_inherits t WHERE t.inhparent=to_regclass($2) AND t.inhrelid=i.indrelid)) IS TRUE,
 i.indisvalid AND i.indisready AND i.indislive
 FROM pg_inherits h JOIN pg_class c ON c.oid=h.inhrelid JOIN pg_index i ON i.indexrelid=c.oid
 JOIN pg_am am ON am.oid=c.relam JOIN pg_class leaf ON leaf.oid=i.indrelid
 JOIN pg_namespace leafns ON leafns.oid=leaf.relnamespace CROSS JOIN pg_index e
 WHERE h.inhparent=to_regclass($1) AND e.indexrelid='pg_temp.milvago_erasure_index_expected'::regclass
 ORDER BY leaf.relname LIMIT 4098`, "public."+spec.name, "public."+spec.table, false, append(append([]string{}, spec.keys...), spec.included...))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	attached := make(map[string]bool)
	for rows.Next() {
		var leaf string
		var compatible, live bool
		if err := rows.Scan(&leaf, &compatible, &live); err != nil {
			return nil, err
		}
		if !compatible || !live || attached[leaf] || len(attached) >= 4097 {
			return nil, errors.New("attached source index has incompatible storage, definition or lifecycle")
		}
		attached[leaf] = true
	}
	return attached, rows.Err()
}

const readmodelSourceIndexShapeSQL = `c.relowner=current_user::regrole AND c.relpersistence='p'
 AND c.relkind=CASE WHEN $3 THEN 'I'::"char" ELSE 'i'::"char" END
 AND am.amname='btree' AND NOT i.indisunique AND NOT i.indisexclusion AND NOT i.indisprimary
 AND i.indexprs IS NULL AND i.indnkeyatts=e.indnkeyatts AND i.indnatts=e.indnatts AND i.indclass=e.indclass
 AND i.indcollation=e.indcollation AND i.indoption=e.indoption
 AND pg_get_expr(i.indpred,i.indrelid) IS NOT DISTINCT FROM pg_get_expr(e.indpred,e.indrelid)
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n)
 JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=p.attnum ORDER BY p.n)=$4::text[]`

func conversationErasureSourceIndexState(ctx context.Context, conn *pgx.Conn, schema, name, table string, partitioned bool) (state conversationErasureSourceIndexStatus, resultErr error) {
	spec, err := readmodelSourceIndexDefinition("erasure")
	if err != nil {
		return state, err
	}
	return readmodelSourceIndexState(ctx, conn, schema, name, table, partitioned, spec)
}

func readmodelSourceIndexState(ctx context.Context, conn *pgx.Conn, schema, name, table string, partitioned bool, spec readmodelWorkIndexSpec) (state conversationErasureSourceIndexStatus, resultErr error) {
	var compatible bool
	err := conn.QueryRow(ctx, `SELECT i.indrelid=to_regclass($2) AND `+readmodelSourceIndexShapeSQL+`,
 i.indisvalid,i.indisready,i.indislive,coalesce((SELECT ns.nspname||'.'||p.relname FROM pg_inherits h
 JOIN pg_class p ON p.oid=h.inhparent JOIN pg_namespace ns ON ns.oid=p.relnamespace WHERE h.inhrelid=c.oid),'')
 FROM pg_class c JOIN pg_index i ON i.indexrelid=c.oid JOIN pg_am am ON am.oid=c.relam CROSS JOIN pg_index e
 WHERE c.oid=to_regclass($1) AND e.indexrelid='pg_temp.milvago_erasure_index_expected'::regclass`, pgx.Identifier{schema, name}.Sanitize(), table, partitioned, append(append([]string{}, spec.keys...), spec.included...)).Scan(&compatible, &state.valid, &state.ready, &state.live, &state.parent)
	if err != nil {
		return state, err
	}
	if !compatible {
		return state, errors.New("conversation erasure source index has incompatible owner, table, columns, ordering or predicate")
	}
	return state, nil
}
