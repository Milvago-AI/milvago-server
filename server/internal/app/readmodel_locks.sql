-- Projectors need native FK lock ordering without UPDATE authority on sources.
CREATE OR REPLACE FUNCTION public.readmodel_lock_parents(tenant uuid) RETURNS SETOF integer
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto ROWS 1 AS $parents$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 PERFORM 1 FROM public.organizations WHERE id=tenant FOR KEY SHARE;
 IF NOT FOUND THEN RETURN; END IF;
 RETURN QUERY SELECT retention_days FROM public.settings WHERE organization_id=tenant FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'projection organization settings unavailable'; END IF;
END $parents$;
CREATE OR REPLACE FUNCTION public.readmodel_lock_devices(tenant uuid,device_keys uuid[],skip_busy boolean) RETURNS SETOF uuid
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto ROWS 500 AS $devices$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF cardinality(device_keys)>500 THEN
  RAISE EXCEPTION 'projection device lock batch exceeds its bound' USING ERRCODE='22023';
 END IF;
 IF skip_busy THEN
  RETURN QUERY SELECT d.id FROM public.devices d WHERE d.organization_id=tenant AND d.id=ANY(device_keys) ORDER BY d.id FOR KEY SHARE SKIP LOCKED;
 ELSE
  RETURN QUERY SELECT d.id FROM public.devices d WHERE d.organization_id=tenant AND d.id=ANY(device_keys) ORDER BY d.id FOR KEY SHARE;
 END IF;
END $devices$;
REVOKE ALL ON FUNCTION public.readmodel_lock_parents(uuid),public.readmodel_lock_devices(uuid,uuid[],boolean) FROM PUBLIC;

-- Keep inheritance in the application's single shared implementation. This
-- projection reveals just the two retention controls, with original JSON types
-- so malformed policy is rejected by the same decoder as console reads.
CREATE OR REPLACE FUNCTION public.readmodel_privacy_level(tenant uuid)
RETURNS TABLE(configuration jsonb,revision bigint)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog AS $privacy$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 RETURN QUERY SELECT jsonb_strip_nulls(jsonb_build_object('identity_link_days',p.configuration->'identity_link_days',
  'lock_descendants',p.configuration->'lock_descendants')),p.revision FROM public.privacy_settings p WHERE p.organization_id=tenant;
 IF NOT FOUND THEN RETURN QUERY SELECT '{}'::jsonb,1::bigint; END IF;
END $privacy$;
REVOKE ALL ON FUNCTION public.readmodel_privacy_level(uuid) FROM PUBLIC;
