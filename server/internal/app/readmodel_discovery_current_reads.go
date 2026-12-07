package app

func discoveryApplicationTotalsQuery(s *Session, projected bool) string {
	if !projected {
		return `SELECT count(*),coalesce((SELECT status FROM discovery_reviews WHERE organization_id=$1 AND application_id=$2),'review'),min(first_seen),max(last_seen)
 FROM ` + discoveryInventorySource(s) + ` WHERE organization_id=$1 AND application_id=$2 AND expires_at>now()`
	}
	return `WITH counts AS (
 SELECT observations,first_seen,last_seen FROM public.read_discovery_current_scopes($1,ARRAY[$2::text],false)
 UNION ALL SELECT observations,first_seen,last_seen FROM (` + discoveryAdditionalInventoryRollup(s) + `) x WHERE application_id=$2
 ) SELECT coalesce(sum(observations),0)::bigint,coalesce((SELECT status FROM public.discovery_reviews WHERE organization_id=$1 AND application_id=$2),'review'),
 min(first_seen),max(last_seen) FROM counts`
}

func discoverySummaryQuery(s *Session, projected bool) string {
	if !projected {
		return `SELECT application_id,count(DISTINCT device_id) FROM ` + discoveryInventorySource(s) + `
 WHERE organization_id=$1 AND expires_at>now() GROUP BY application_id HAVING count(DISTINCT device_id)>=$2 ORDER BY application_id LIMIT 100`
	}
	return `WITH devices AS (
 SELECT application_id,device_id FROM public.read_discovery_current_scopes($1,ARRAY[]::text[],true)
 UNION ALL SELECT application_id,device_id FROM (` + discoveryAdditionalInventoryRollup(s) + `) x
 ) SELECT application_id,count(DISTINCT device_id) FROM devices GROUP BY application_id
 HAVING count(DISTINCT device_id)>=$2 ORDER BY application_id LIMIT 100`
}
