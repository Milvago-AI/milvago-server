package app

// Availability chooses the optional implementation, never certifies its data.
// The bulk reader checks coverage and overlays dirty/source data itself in the
// same statement snapshot, including during upgrade and historical backfill.
func conversationChronologyBulkAvailable() string {
	return `(to_regprocedure('public.read_conversation_chronology_bulk(uuid,uuid[],text[],text[],text[],jsonb)') IS NOT NULL
 AND to_regprocedure('public.read_conversation_chronology_bulk_members(uuid,uuid[],text[],text[],text[],jsonb)') IS NOT NULL)`
}

func conversationChronologyProjectionAvailable() string {
	return `(` + conversationChronologyBulkAvailable() + ` AND to_regprocedure('public.read_conversation_chronology_bulk_projection(uuid,uuid[],text[],text[],text[],jsonb)') IS NOT NULL)`
}

// Names are server-owned CTE names. Separate count and byte buckets keep a
// frame below the SQL interface's bound even when one scope has many keys.
func conversationChronologyBulkKeys(name, requests string, members bool) string {
	function, columns := "milvago_conversation_chronology_bulk_keys", ""
	if members {
		function, columns = "milvago_conversation_chronology_bulk_members", ",k.first_at"
	}
	return conversationChronologyBulkBatches(name, requests, function, columns)
}

func conversationChronologyBulkProjection(name, requests string) string {
	return conversationChronologyBulkBatches(name, requests, "milvago_conversation_chronology_bulk_projection", ",k.raw_key,k.first_at")
}

func conversationChronologyBulkBatches(name, requests, function, columns string) string {
	return name + `_numbered AS MATERIALIZED (
 SELECT r.*,row_number() OVER(PARTITION BY organization_id ORDER BY device_id,source,tool,provider,keys) AS n,
 pg_column_size(to_jsonb(keys))::bigint+pg_column_size(device_id)+pg_column_size(source)+pg_column_size(tool)+pg_column_size(provider)+1024 AS frame_bytes
 FROM ` + requests + ` r),
 ` + name + `_measured AS MATERIALIZED (
 SELECT r.*,sum(frame_bytes) OVER(PARTITION BY organization_id,(n-1)/256 ORDER BY n ROWS UNBOUNDED PRECEDING)-frame_bytes AS byte_start
 FROM ` + name + `_numbered r),
 ` + name + `_bulk_batches AS MATERIALIZED (
 SELECT organization_id,array_agg(device_id ORDER BY n) AS devices,array_agg(source ORDER BY n) AS sources,
 array_agg(tool ORDER BY n) AS tools,array_agg(provider ORDER BY n) AS providers,jsonb_agg(to_jsonb(keys) ORDER BY n) AS key_sets
 FROM ` + name + `_measured GROUP BY organization_id,(n-1)/256,floor(byte_start/524288)),
 ` + name + ` AS MATERIALIZED (
 SELECT r.organization_id,r.devices[k.request_index] AS device_id,r.sources[k.request_index] AS source,
 r.tools[k.request_index] AS tool,r.providers[k.request_index] AS provider,k.initial_key,k.group_key` + columns + `
 FROM ` + name + `_bulk_batches r JOIN LATERAL public.` + function + `(r.organization_id,r.devices,r.sources,r.tools,r.providers,r.key_sets) k ON true)`
}
