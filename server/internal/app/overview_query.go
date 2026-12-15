package app

import "strings"

// Aggregate the source stream once. Reusing materialized raw-event CTEs for
// every counter makes the dashboard spill millions of source tuples to disk.
// The same shape also accepts weighted, transactionally maintained summaries.
// Both paths use UTC hours: grouping UTC summaries in a fractional-offset
// session timezone would move events across the original hour boundaries.
func overviewQuery(legacyProjection bool) string {
	return overviewQueryWithProjections(legacyProjection, false)
}

func overviewQueryWithProjections(legacyProjection, shadowProjection bool) string {
	return overviewStatement(legacyProjection, shadowProjection, false)
}

// In the direct read, $1 is the start of the day-long report and $2 is
// the oldest instant needed to classify file uploads.
func overviewStatement(legacyProjection, shadowProjection, direct bool) string {
	legacy := `SELECT occurred_at,provider,action,'prompt'::text AS kind,1::bigint AS weight FROM public.events
 WHERE occurred_at>=greatest(now()-interval '24 hours',(SELECT public.conversation_retained_after())) AND occurred_at<=statement_timestamp()`
	if legacyProjection {
		legacy = `SELECT occurred_at,provider,action,'prompt'::text AS kind,events AS weight
  FROM public.read_legacy_overview($1::uuid,now()-interval '24 hours',statement_timestamp())`
	}
	upload := attachmentOnly("e")
	recent := ""
	if direct {
		recent = " AND occurred_at >= $1::timestamptz"
		legacy += recent
		upload = attachmentPredicate("e", 2)
	}
	shadow := `SELECT occurred_at,provider,action,kind,1::bigint FROM public.shadow_event_metadata e
 WHERE source='browser' AND occurred_at>=now()-interval '24 hours' AND occurred_at<=statement_timestamp()
 AND NOT ` + upload + recent
	if shadowProjection {
		shadow = `SELECT occurred_at,provider,action,kind,events FROM public.read_shadow_overview($1::uuid,now()-interval '24 hours',statement_timestamp())
 UNION ALL SELECT occurred_at,provider,action,kind,1::bigint FROM public.shadow_event_metadata e
 WHERE source='browser' AND ((kind='prompt' AND characters=0 AND correlation_id<>'') OR octet_length(provider)>800)
 AND occurred_at>=greatest(now()-interval '24 hours',(SELECT public.conversation_retained_after())) AND occurred_at<=statement_timestamp()
 AND NOT ` + attachmentOnly("e")
	}
	return strings.NewReplacer("__LEGACY__", legacy, "__SHADOW__", shadow).Replace(`WITH recent AS NOT MATERIALIZED (
 __LEGACY__
 UNION ALL __SHADOW__
 ), grouped AS MATERIALIZED (
 SELECT provider,date_trunc('hour',occurred_at,'UTC') AS hour,grouping(provider) AS all_providers,
 grouping(date_trunc('hour',occurred_at,'UTC')) AS all_hours,
 coalesce(sum(weight) FILTER(WHERE kind='prompt'),0)::bigint AS events,
 coalesce(sum(weight) FILTER(WHERE kind='prompt' AND action='blocked'),0)::bigint AS blocked,
 coalesce(sum(weight) FILTER(WHERE kind='navigation'),0)::bigint AS navigations
 FROM recent GROUP BY GROUPING SETS((),(provider),(date_trunc('hour',occurred_at,'UTC')))
 ), device_counts AS (
 SELECT count(*) AS devices,count(*) FILTER(WHERE status='approved' AND last_seen>now()-interval '24 hours') AS active,
 count(*) FILTER(WHERE status='pending') AS pending FROM public.devices
 ), hours AS (
 SELECT generate_series(date_trunc('hour',now(),'UTC')-interval '23 hours',date_trunc('hour',now(),'UTC'),interval '1 hour') AS hour
 ) SELECT jsonb_build_object('period_hours',24,
 'events',(SELECT events FROM grouped WHERE all_providers=1 AND all_hours=1),
 'navigations',(SELECT navigations FROM grouped WHERE all_providers=1 AND all_hours=1),
 'blocked',(SELECT blocked FROM grouped WHERE all_providers=1 AND all_hours=1),
 'devices',(SELECT devices FROM device_counts),'active_devices',(SELECT active FROM device_counts),'pending_devices',(SELECT pending FROM device_counts),
 'providers',coalesce((SELECT jsonb_agg(x ORDER BY x.events DESC,x.name) FROM
 (SELECT provider AS name,events,blocked FROM grouped WHERE all_providers=0 AND all_hours=1 AND events>0) x),'[]'::jsonb),
 'timeline',(SELECT jsonb_agg(x ORDER BY x.hour) FROM (
 SELECT h.hour,coalesce(g.events,0) AS events,coalesce(g.blocked,0) AS blocked FROM hours h
 LEFT JOIN grouped g ON g.all_providers=1 AND g.all_hours=0 AND g.hour=h.hour) x))`)
}
