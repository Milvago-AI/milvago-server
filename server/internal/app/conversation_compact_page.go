package app

import (
	"strings"
	"time"
)

// Aggregate routing headers before materializing them. The ordinary period-only
// list needs groups, not several copies of every retained message. An unresolved
// identifier selects the existing chronological implementation in the same
// statement snapshot; a concurrent ingest cannot invalidate that decision.
func conversationCompactLegacyPageKeys(f shadowFilter) (string, bool) {
	if len(f.Args) != 2 || len(f.Criteria) != 2 || f.Criteria["from"] == nil || f.Criteria["to"] == nil ||
		f.Where != "TRUE AND e.occurred_at >= $1 AND e.occurred_at <= $2" ||
		f.From.IsZero() || !f.From.Before(f.To) || f.To.Sub(f.From) > 31*24*time.Hour {
		return "", false
	}
	legacy := strings.TrimPrefix(legacyConversationPageKeys(f), "WITH ")
	legacy = strings.Replace(legacy, "public.milvago_conversation_candidates($1,$2)",
		"public.milvago_conversation_candidates(CASE WHEN (SELECT NOT named_only FROM compact_route) THEN $1::timestamptz ELSE NULL::timestamptz END,$2)", 1)
	return `WITH compact_candidate_groups AS MATERIALIZED (
 WITH model AS MATERIALIZED (SELECT * FROM public.milvago_conversation_route_groups($3::uuid,$1,$2,''::text,false)),
 model_route AS MATERIALIZED (SELECT coalesce(bool_and(ready),false) AS ready FROM model)
 SELECT organization_id,device_id,group_key,last_at,has_messages FROM model
 WHERE device_id IS NOT NULL AND (SELECT ready FROM model_route)
 UNION ALL
 SELECT e.organization_id,e.device_id,CASE WHEN e.conversation_id<>'' THEN 'conv:'||e.conversation_id END AS group_key,
 max(e.occurred_at) AS last_at,bool_or(e.kind IN ('prompt','response')) AS has_messages
 FROM public.conversation_eligible_metadata e
 WHERE e.organization_id=$3::uuid AND e.organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid
 AND e.source IN ('browser','native') AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='')
 AND NOT (SELECT ready FROM model_route) AND ` + f.Where + ` AND NOT ` + conversationPageAttachmentOnly("e") + `
 GROUP BY e.organization_id,e.device_id,e.conversation_id),
 compact_route AS MATERIALIZED (
 SELECT coalesce(bool_and(group_key IS NOT NULL),true) AS named_only FROM compact_candidate_groups),
 ` + legacy + `, list_groups AS (
 SELECT organization_id,device_id,group_key,last_at FROM compact_candidate_groups
 WHERE (SELECT named_only FROM compact_route) AND has_messages
 UNION ALL
 SELECT k.organization_id,k.device_id,k.group_key,max(k.occurred_at) AS last_at FROM conversation_keys k
 WHERE NOT (SELECT named_only FROM compact_route) AND NOT ` + conversationPageAttachmentOnly("k") + `
 GROUP BY k.organization_id,k.device_id,k.group_key
 HAVING count(*) FILTER(WHERE k.kind IN ('prompt','response'))>0)`, true
}

// Retain the narrow enrichment already read through protected metadata. A second
// point lookup for every message would repeat the same source and policy work.
func conversationCompactEnrichmentFields(projectFiles bool) string {
	files := "e.has_files"
	if projectFiles {
		files = "jsonb_array_length(e.files)>0 AS has_files"
	}
	return "e.action,e.model,e.effort,e.session," + files
}

// Fetch each selected device once, even when a page contains many of its threads.
func conversationCompactPageEventKeys(f shadowFilter) string {
	return `, compact_page_devices AS MATERIALIZED (
 SELECT organization_id,device_id,array_agg(substr(group_key,6)) AS conversation_ids FROM list_page
 WHERE (SELECT named_only FROM compact_route) GROUP BY organization_id,device_id),
 page_keys AS MATERIALIZED (
 SELECT e.organization_id,e.id,e.device_id,e.occurred_at,e.kind,e.source,e.tool,e.provider,e.conversation_id,e.correlation_id,e.characters,
 'conv:'||e.conversation_id AS group_key,` + conversationCompactEnrichmentFields(false) + ` FROM compact_page_devices p
 JOIN LATERAL (SELECT e.organization_id,e.id,e.device_id,e.occurred_at,e.kind,e.source,e.tool,e.provider,e.conversation_id,e.correlation_id,e.characters,
 ` + conversationCompactEnrichmentFields(true) + `
 FROM public.conversation_eligible_metadata e WHERE e.organization_id=p.organization_id AND e.device_id=p.device_id
 AND e.conversation_id=ANY(p.conversation_ids) AND e.source IN ('browser','native')
 AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='')
 AND ` + f.Where + ` AND NOT ` + conversationPageAttachmentOnly("e") + ` OFFSET 0) e ON true
 UNION ALL
 SELECT k.organization_id,k.id,k.device_id,k.occurred_at,k.kind,k.source,k.tool,k.provider,k.conversation_id,k.correlation_id,k.characters,k.group_key,
 ` + conversationCompactEnrichmentFields(true) + `
 FROM conversation_keys k JOIN list_page p ON p.organization_id=k.organization_id AND p.device_id=k.device_id AND p.group_key=k.group_key
 ` + conversationPeriodPageEventLookup("k", "id", "occurred_at") + `
 WHERE NOT (SELECT named_only FROM compact_route) AND NOT ` + conversationPageAttachmentOnly("k") + `)`
}
