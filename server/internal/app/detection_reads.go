package app

// The compatibility reader uses the same bounded current window as the worker
// projection. Historical period selections are served by historical tasks.
const candidateDomainsQuery = `SELECT jsonb_build_object(
 'window_days',(SELECT least(31,retention_days) FROM settings WHERE organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid),
 'discovery_enabled',$4::boolean,
 'items',coalesce((SELECT jsonb_agg(c) FROM (SELECT domain,count,first_seen,last_seen,status FROM candidate_domains WHERE domain<>ALL($3) ORDER BY last_seen DESC LIMIT 500) c),'[]'),
 'platforms',coalesce((SELECT jsonb_agg(p) FROM (
   SELECT provider,count(*) visits,count(*) FILTER(WHERE action='blocked') blocked,count(DISTINCT device_id) devices,count(DISTINCT user_key) FILTER(WHERE user_key<>'') accounts,max(occurred_at) last_seen
   FROM shadow_event_metadata WHERE detector='presence' AND occurred_at>statement_timestamp()-interval '31 days' AND occurred_at<=statement_timestamp() AND provider<>ALL($2) AND provider<>ALL($3) GROUP BY provider HAVING count(DISTINCT device_id)>=$1 ORDER BY max(occurred_at) DESC LIMIT 256) p),'[]'))`

const candidateDomainsReadmodelsQuery = `SELECT jsonb_build_object(
 'window_days',(SELECT least(31,retention_days) FROM settings WHERE organization_id=$5),
 'preparing',NOT public.current_presence_ready($5,$6,false),
 'discovery_enabled',$4::boolean,
 'items',coalesce((SELECT jsonb_agg(c) FROM (SELECT domain,count,first_seen,last_seen,status FROM candidate_domains WHERE domain<>ALL($3) ORDER BY last_seen DESC LIMIT 500) c),'[]'),
 'platforms',coalesce((SELECT jsonb_agg(p) FROM (
  SELECT provider,visits,blocked,devices,accounts,last_seen FROM public.read_current_presence_platforms($5,$6,$1,$2::text[]||$3::text[])
  ORDER BY last_seen DESC,provider LIMIT 256) p),'[]'))`
