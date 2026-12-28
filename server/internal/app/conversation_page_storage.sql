CREATE INDEX IF NOT EXISTS shadow_events_recent_conversation_headers
 ON public.shadow_events(organization_id,source,occurred_at DESC,id DESC,device_id DESC)
 INCLUDE(tool,provider,kind,conversation_id,correlation_id,characters,collaborator_id)
 WHERE source IN ('browser','native') AND NOT(kind='navigation' AND conversation_id='' AND correlation_id='');
CREATE INDEX IF NOT EXISTS shadow_events_retained_correlation_headers
 ON public.shadow_events(organization_id,device_id,source,tool,provider,correlation_id)
 INCLUDE(id,kind,conversation_id,occurred_at,characters) WHERE correlation_id<>'';
CREATE INDEX IF NOT EXISTS shadow_events_conversation_scope_headers
 ON public.shadow_events(organization_id,device_id,source,tool,provider,occurred_at,id)
 INCLUDE(kind,conversation_id,correlation_id,characters,collaborator_id)
 WHERE NOT(kind='navigation' AND conversation_id='' AND correlation_id='');
-- Only messages that grouping may attach to another conversation; usually almost
-- empty. The predicate must stay identical to the one in readNamedThread.
CREATE INDEX IF NOT EXISTS shadow_events_unnamed_route
 ON public.shadow_events(organization_id,device_id,occurred_at)
 WHERE NOT(kind='navigation' AND conversation_id='' AND correlation_id='')
 AND (conversation_id='' OR (kind='prompt' AND characters=0 AND correlation_id<>''));

CREATE OR REPLACE FUNCTION public.milvago_conversation_candidates(requested_from timestamptz,requested_to timestamptz)
 RETURNS TABLE(organization_id uuid,id uuid,device_id uuid,occurred_at timestamptz,kind text,source text,tool text,provider text,
 conversation_id text,correlation_id text,characters integer,collaborator_id uuid)
 LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,public SET enable_sort=off AS $function$
DECLARE tenant uuid:=nullif(current_setting('milvago.organization_id',true),'')::uuid;
BEGIN
 IF tenant IS NULL THEN RETURN; END IF;
 RETURN QUERY EXECUTE $query$
 SELECT e.organization_id,e.id,e.device_id,e.occurred_at,e.kind,e.source,e.tool,e.provider,e.conversation_id,e.correlation_id,e.characters,e.collaborator_id
 FROM public.conversation_eligible_metadata e WHERE e.organization_id=$1 AND e.occurred_at>=$2 AND e.occurred_at<=$3
 AND e.source IN ('browser','native') AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='')
 ORDER BY e.source,e.occurred_at DESC,e.id DESC,e.device_id DESC
 $query$ USING tenant,requested_from,requested_to;
END $function$;

CREATE OR REPLACE FUNCTION public.milvago_conversation_correlation_keys(requested_organization uuid,requested_device uuid,
 requested_source text,requested_tool text,requested_provider text,key_values text[])
 RETURNS TABLE(correlation_id text,conversation_id text)
 LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,public SET enable_sort=off AS $function$
BEGIN
 IF cardinality(key_values)>256 THEN
  RAISE EXCEPTION 'Correlation key batch exceeds its bound' USING ERRCODE='22023';
 END IF;
 IF to_regprocedure('public.read_conversation_correlations(uuid,uuid,text,text,text,text[])') IS NOT NULL THEN
  RETURN QUERY SELECT * FROM public.read_conversation_correlations(requested_organization,requested_device,
   requested_source,requested_tool,requested_provider,key_values);
  RETURN;
 END IF;
 RETURN QUERY EXECUTE $query$
 SELECT e.correlation_id,min(e.conversation_id) FROM public.conversation_eligible_metadata e
 WHERE e.organization_id=$1 AND e.device_id=$2 AND e.source=$3 AND e.tool=$4 AND e.provider=$5
 AND e.correlation_id<>'' AND e.correlation_id=ANY($6) AND e.conversation_id<>'' GROUP BY e.correlation_id ORDER BY e.correlation_id
 $query$ USING requested_organization,requested_device,requested_source,requested_tool,requested_provider,key_values;
END $function$;

CREATE OR REPLACE FUNCTION public.milvago_conversation_correlation_bulk_keys(tenant uuid,
 p_devices uuid[],p_sources text[],p_tools text[],p_providers text[],p_keys text[])
 RETURNS TABLE(request_index integer,conversation_id text)
 LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,public SET enable_sort=off AS $function$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'conversation projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF cardinality(p_devices)>256 OR cardinality(p_devices)<>cardinality(p_sources)
  OR cardinality(p_devices)<>cardinality(p_tools) OR cardinality(p_devices)<>cardinality(p_providers)
  OR cardinality(p_devices)<>cardinality(p_keys)
  OR octet_length(array_send(p_devices))::bigint+octet_length(array_send(p_sources))+octet_length(array_send(p_tools))+octet_length(array_send(p_providers))+octet_length(array_send(p_keys))>1048576
  OR (cardinality(p_devices)>0 AND (array_ndims(p_devices)<>1 OR array_lower(p_devices,1)<>1
   OR array_ndims(p_sources)<>1 OR array_lower(p_sources,1)<>1 OR array_ndims(p_tools)<>1 OR array_lower(p_tools,1)<>1
   OR array_ndims(p_providers)<>1 OR array_lower(p_providers,1)<>1 OR array_ndims(p_keys)<>1 OR array_lower(p_keys,1)<>1))
  OR EXISTS(SELECT 1 FROM unnest(p_devices,p_sources,p_tools,p_providers,p_keys) r(device,source,tool,provider,correlation_id)
   WHERE r.device IS NULL OR r.source IS NULL OR r.tool IS NULL OR r.provider IS NULL OR r.correlation_id IS NULL) THEN
  RAISE EXCEPTION 'invalid conversation correlation scope batch' USING ERRCODE='22023';
 END IF;
 IF cardinality(p_devices)=0 THEN RETURN; END IF;
 IF to_regprocedure('public.read_conversation_correlation_bulk(uuid,uuid[],text[],text[],text[],text[])') IS NOT NULL THEN
  RETURN QUERY SELECT * FROM public.read_conversation_correlation_bulk(tenant,p_devices,p_sources,p_tools,p_providers,p_keys);
  RETURN;
 END IF;
 RETURN QUERY EXECUTE $query$
 SELECT r.n::integer,min(e.conversation_id) FROM
 unnest($2::uuid[],$3::text[],$4::text[],$5::text[],$6::text[]) WITH ORDINALITY r(device,source,tool,provider,correlation_id,n)
 JOIN public.conversation_eligible_metadata e ON e.organization_id=$1 AND e.device_id=r.device
 AND e.source=r.source AND e.tool=r.tool AND e.provider=r.provider AND e.correlation_id=r.correlation_id
 WHERE e.device_id=ANY($2::uuid[]) AND e.correlation_id<>'' AND e.conversation_id<>'' GROUP BY r.n
 $query$ USING tenant,p_devices,p_sources,p_tools,p_providers,p_keys;
END $function$;

CREATE OR REPLACE FUNCTION public.milvago_conversation_scope_headers(requested_organization uuid,requested_device uuid,
 requested_source text,requested_tool text,requested_provider text)
 RETURNS TABLE(organization_id uuid,id uuid,device_id uuid,occurred_at timestamptz,kind text,source text,tool text,provider text,
 conversation_id text,correlation_id text,characters integer,collaborator_id uuid)
 LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,public SET enable_sort=off AS $function$
BEGIN
 RETURN QUERY EXECUTE $query$
 SELECT e.organization_id,e.id,e.device_id,e.occurred_at,e.kind,e.source,e.tool,e.provider,e.conversation_id,e.correlation_id,e.characters,e.collaborator_id
 FROM public.conversation_eligible_metadata e WHERE e.organization_id=$1 AND e.device_id=$2 AND e.source=$3 AND e.tool=$4 AND e.provider=$5
 AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='') ORDER BY e.occurred_at,e.id
 $query$ USING requested_organization,requested_device,requested_source,requested_tool,requested_provider;
END $function$;

CREATE OR REPLACE FUNCTION public.milvago_conversation_chronology_ready(requested_organization uuid,requested_device uuid,
 requested_source text,requested_tool text,requested_provider text)
 RETURNS boolean LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,public SET enable_sort=off AS $function$
BEGIN
 IF to_regprocedure('public.conversation_chronology_ready(uuid,uuid,text,text,text)') IS NULL
  OR to_regprocedure('public.read_conversation_chronology(uuid,uuid,text,text,text,text[])') IS NULL
  OR to_regprocedure('public.read_conversation_chronology_members(uuid,uuid,text,text,text,text[])') IS NULL THEN RETURN false; END IF;
 RETURN public.conversation_chronology_ready(requested_organization,requested_device,requested_source,requested_tool,requested_provider);
END $function$;

CREATE OR REPLACE FUNCTION public.milvago_conversation_chronology_keys(requested_organization uuid,requested_device uuid,
 requested_source text,requested_tool text,requested_provider text,key_values text[])
 RETURNS TABLE(initial_key text,group_key text)
 LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,public SET enable_sort=off AS $function$
BEGIN
 IF to_regprocedure('public.read_conversation_chronology(uuid,uuid,text,text,text,text[])') IS NULL THEN
  RAISE EXCEPTION 'conversation chronology is not prepared' USING ERRCODE='55000';
 END IF;
 RETURN QUERY SELECT * FROM public.read_conversation_chronology(requested_organization,requested_device,
  requested_source,requested_tool,requested_provider,key_values);
END $function$;

CREATE OR REPLACE FUNCTION public.milvago_conversation_chronology_members(requested_organization uuid,requested_device uuid,
 requested_source text,requested_tool text,requested_provider text,key_values text[])
 RETURNS TABLE(initial_key text,group_key text,first_at timestamptz)
 LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,public SET enable_sort=off AS $function$
BEGIN
 IF to_regprocedure('public.read_conversation_chronology_members(uuid,uuid,text,text,text,text[])') IS NULL THEN
  RAISE EXCEPTION 'conversation chronology members are not prepared' USING ERRCODE='55000';
 END IF;
 RETURN QUERY SELECT * FROM public.read_conversation_chronology_members(requested_organization,requested_device,
  requested_source,requested_tool,requested_provider,key_values);
END $function$;

CREATE OR REPLACE FUNCTION public.milvago_conversation_chronology_bulk_keys(tenant uuid,
 p_devices uuid[],p_sources text[],p_tools text[],p_providers text[],p_key_sets jsonb)
 RETURNS TABLE(request_index integer,initial_key text,group_key text)
 LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,public SET enable_sort=off AS $function$
BEGIN
 IF to_regprocedure('public.read_conversation_chronology_bulk(uuid,uuid[],text[],text[],text[],jsonb)') IS NULL THEN
  RAISE EXCEPTION 'conversation chronology bulk reader is not prepared' USING ERRCODE='55000';
 END IF;
 RETURN QUERY SELECT * FROM public.read_conversation_chronology_bulk(tenant,p_devices,p_sources,p_tools,p_providers,p_key_sets);
END $function$;

CREATE OR REPLACE FUNCTION public.milvago_conversation_chronology_bulk_members(tenant uuid,
 p_devices uuid[],p_sources text[],p_tools text[],p_providers text[],p_key_sets jsonb)
 RETURNS TABLE(request_index integer,initial_key text,group_key text,first_at timestamptz)
 LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,public SET enable_sort=off AS $function$
BEGIN
 IF to_regprocedure('public.read_conversation_chronology_bulk_members(uuid,uuid[],text[],text[],text[],jsonb)') IS NULL THEN
  RAISE EXCEPTION 'conversation chronology bulk members are not prepared' USING ERRCODE='55000';
 END IF;
 RETURN QUERY SELECT * FROM public.read_conversation_chronology_bulk_members(tenant,p_devices,p_sources,p_tools,p_providers,p_key_sets);
END $function$;

CREATE OR REPLACE FUNCTION public.milvago_conversation_chronology_bulk_projection(tenant uuid,
 p_devices uuid[],p_sources text[],p_tools text[],p_providers text[],p_key_sets jsonb)
 RETURNS TABLE(request_index integer,initial_key text,group_key text,raw_key text,first_at timestamptz)
 LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,public SET enable_sort=off AS $function$
BEGIN
 IF to_regprocedure('public.read_conversation_chronology_bulk_projection(uuid,uuid[],text[],text[],text[],jsonb)') IS NULL THEN
  RAISE EXCEPTION 'conversation chronology projection is not prepared' USING ERRCODE='55000';
 END IF;
 RETURN QUERY SELECT * FROM public.read_conversation_chronology_bulk_projection(tenant,p_devices,p_sources,p_tools,p_providers,p_key_sets);
END $function$;

CREATE OR REPLACE FUNCTION public.milvago_conversation_route_groups(tenant uuid,requested_from timestamptz,requested_to timestamptz,requested_source text,retained boolean)
RETURNS TABLE(organization_id uuid,device_id uuid,group_key text,last_at timestamptz,has_messages boolean,ready boolean,source text,tool text,provider text)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,public SET enable_sort=off AS $function$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='conversation routing organization scope mismatch';
 END IF;
 IF to_regprocedure('public.read_conversation_route_groups(uuid,timestamptz,timestamptz,text,boolean)') IS NULL THEN
  RETURN QUERY SELECT tenant,NULL::uuid,NULL::text,NULL::timestamptz,false,false,NULL::text,NULL::text,NULL::text;RETURN;
 END IF;
 RETURN QUERY SELECT * FROM public.read_conversation_route_groups(tenant,requested_from,requested_to,requested_source,retained);
END $function$;
REVOKE ALL ON FUNCTION public.milvago_conversation_route_groups(uuid,timestamptz,timestamptz,text,boolean) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.milvago_conversation_candidates(timestamptz,timestamptz),
 public.milvago_conversation_correlation_keys(uuid,uuid,text,text,text,text[]),
 public.milvago_conversation_correlation_bulk_keys(uuid,uuid[],text[],text[],text[],text[]),
 public.milvago_conversation_scope_headers(uuid,uuid,text,text,text),
 public.milvago_conversation_chronology_ready(uuid,uuid,text,text,text),
 public.milvago_conversation_chronology_keys(uuid,uuid,text,text,text,text[]),
 public.milvago_conversation_chronology_bulk_keys(uuid,uuid[],text[],text[],text[],jsonb),
 public.milvago_conversation_chronology_bulk_members(uuid,uuid[],text[],text[],text[],jsonb),
 public.milvago_conversation_chronology_members(uuid,uuid,text,text,text,text[]),
 public.milvago_conversation_chronology_bulk_projection(uuid,uuid[],text[],text[],text[],jsonb) FROM PUBLIC;
