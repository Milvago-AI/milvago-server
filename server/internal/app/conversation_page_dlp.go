package app

// Batch only already selected event keys. Presence is still resolved from the
// physical, unexpired evidence by the same tenant-scoped availability contract.
func conversationPageDLPKeys() string {
	return `, page_dlp_requests AS MATERIALIZED (
 SELECT organization_id,device_id,id,row_number() OVER (
  PARTITION BY organization_id ORDER BY device_id,id,occurred_at,group_key) AS n
 FROM keyed_metadata),
 page_dlp_batches AS MATERIALIZED (
 SELECT organization_id,array_agg(device_id ORDER BY n) AS devices,array_agg(id ORDER BY n) AS events
 FROM page_dlp_requests GROUP BY organization_id,(n-1)/256),
 page_dlp_available AS MATERIALIZED (
 SELECT b.organization_id,b.devices[k.request_index] AS device_id,b.events[k.request_index] AS id
 FROM page_dlp_batches b JOIN LATERAL public.retained_dlp_available_bulk(b.organization_id,b.devices,b.events) k ON true),
 keyed AS (
 SELECT e.*,EXISTS(SELECT 1 FROM page_dlp_available d
 WHERE d.organization_id=e.organization_id AND d.device_id=e.device_id AND d.id=e.id) AS has_dlp
 FROM keyed_metadata e)`
}
