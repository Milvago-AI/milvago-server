package app

import "strings"

func conversationHeaderFilter(f shadowFilter) bool {
	for key := range f.Criteria {
		switch key {
		case "from", "to", "view", "device_id", "device_name", "provider", "tool", "kind", "regex":
		default:
			return false
		}
	}
	return true
}

// The snapshot timestamp completes the ordering index's prefix as well as the
// logical primary key. Stale statistics must not turn a page event lookup into
// a walk through every retained timestamp on the device.
func conversationPageEventLookup(alias, id, at string) string {
	return conversationEventPointLookup(alias, id, at, false)
}

// Constant period bounds prune historical leaves before the page's row-dependent
// timestamp is known. Retained-group views must keep the unbounded point lookup.
func conversationPeriodPageEventLookup(alias, id, at string) string {
	return conversationEventPointLookup(alias, id, at, true)
}

func conversationEventPointLookup(alias, id, at string, period bool) string {
	bounds := ""
	if period {
		bounds = " AND e.occurred_at >= $1 AND e.occurred_at <= $2"
	}
	return " JOIN LATERAL (SELECT e.* FROM shadow_event_metadata e WHERE e.organization_id=" + alias + ".organization_id AND e.device_id=" + alias + ".device_id AND e.id=" + alias + "." + id + " AND e.occurred_at=" + alias + "." + at + bounds + " OFFSET 0) e ON true"
}

// Legacy lists filter individual records before computing their counters. A
// known conversation ID therefore needs no retained-history expansion. Resolve
// only missing IDs through correlation; chronological recovery is restricted to
// the ambiguous scopes that actually occur in the selected candidate records.
func legacyConversationPageKeys(f shadowFilter) string {
	join := " FROM public.milvago_conversation_candidates($1,$2) e"
	if !conversationHeaderFilter(f) {
		join = strings.Replace(shadowJoins, "FROM shadow_event_metadata e", "FROM public.milvago_conversation_candidates($1,$2) h"+conversationPageEventLookup("h", "id", "occurred_at"), 1)
	}
	fallback := strings.TrimPrefix(conversationKeysFrom("TRUE", "fallback_events", "fallback_conversation_keys"), "WITH ")
	return `WITH candidate_events AS MATERIALIZED (
 SELECT e.organization_id,e.id,e.device_id,e.occurred_at,e.kind,e.source,e.tool,e.provider,e.conversation_id,e.correlation_id,e.characters
 ` + join + ` WHERE ` + f.Where + ` AND NOT ` + conversationPageAttachmentOnly("e") + `),
 page_correlation_requests AS MATERIALIZED (
 SELECT DISTINCT organization_id,device_id,source,tool,provider,correlation_id FROM candidate_events
 WHERE conversation_id='' AND correlation_id<>''),
 page_correlation_batches AS MATERIALIZED (
 SELECT organization_id,array_agg(device_id ORDER BY n) AS devices,array_agg(source ORDER BY n) AS sources,
 array_agg(tool ORDER BY n) AS tools,array_agg(provider ORDER BY n) AS providers,array_agg(correlation_id ORDER BY n) AS keys
 FROM (SELECT r.*,row_number() OVER(PARTITION BY organization_id ORDER BY device_id,source,tool,provider,correlation_id) AS n
 FROM page_correlation_requests r) r GROUP BY organization_id,(n-1)/256),
 page_correlations AS MATERIALIZED (
 SELECT r.organization_id,r.devices[k.request_index] AS device_id,r.sources[k.request_index] AS source,
 r.tools[k.request_index] AS tool,r.providers[k.request_index] AS provider,r.keys[k.request_index] AS correlation_id,k.conversation_id
 FROM page_correlation_batches r JOIN LATERAL public.milvago_conversation_correlation_bulk_keys(
 r.organization_id,r.devices,r.sources,r.tools,r.providers,r.keys) k ON true),
 page_identified AS MATERIALIZED (
 SELECT e.*,CASE WHEN e.conversation_id<>'' THEN 'conv:'||e.conversation_id
 WHEN k.conversation_id IS NOT NULL THEN 'conv:'||k.conversation_id
 WHEN e.correlation_id<>'' THEN 'corr:'||e.correlation_id ELSE 'event:'||e.id::text END AS initial_key
 FROM candidate_events e LEFT JOIN page_correlations k ON k.organization_id=e.organization_id AND k.device_id=e.device_id
 AND k.source=e.source AND k.tool=e.tool AND k.provider=e.provider AND k.correlation_id=e.correlation_id),
 fallback_scopes AS MATERIALIZED (
 SELECT p.*,` + conversationChronologyBulkAvailable() + ` AS bulk_available
 FROM (SELECT DISTINCT organization_id,device_id,source,tool,provider FROM page_identified
 WHERE source='browser' AND provider IN ('chatgpt.com','chat.openai.com') AND initial_key NOT LIKE 'conv:%') p),
 chronology_requests AS MATERIALIZED (
 SELECT DISTINCT e.organization_id,e.device_id,e.source,e.tool,e.provider,e.initial_key FROM page_identified e
 WHERE e.source='browser' AND e.provider IN ('chatgpt.com','chat.openai.com')
 AND ` + conversationChronologyBulkAvailable() + ` AND e.initial_key NOT LIKE 'conv:%'),
 chronology_batches AS MATERIALIZED (
 SELECT organization_id,device_id,source,tool,provider,array_agg(initial_key ORDER BY initial_key) AS keys FROM (
 SELECT r.*,(row_number() OVER(PARTITION BY organization_id,device_id,source,tool,provider ORDER BY initial_key)-1)/256 AS batch
 FROM chronology_requests r) r GROUP BY organization_id,device_id,source,tool,provider,batch),
 ` + conversationChronologyBulkKeys("page_chronology", "chronology_batches", false) + `,
 fallback_events AS MATERIALIZED (
 SELECT e.*,NULL::tid AS ctid,NULL::oid AS tableoid FROM fallback_scopes p
 JOIN LATERAL public.milvago_conversation_scope_headers(p.organization_id,p.device_id,p.source,p.tool,p.provider) e ON true WHERE NOT p.bulk_available),
 ` + fallback + `,
 conversation_keys AS (
 SELECT e.*,coalesce(h.group_key,k.group_key,e.initial_key) AS group_key FROM page_identified e
 LEFT JOIN fallback_conversation_keys k ON k.device_id=e.device_id AND k.id=e.id
 LEFT JOIN page_chronology h ON h.organization_id=e.organization_id AND h.device_id=e.device_id
 AND h.source=e.source AND h.tool=e.tool AND h.provider=e.provider AND h.initial_key=e.initial_key) `
}
