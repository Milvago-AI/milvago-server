-- Only the projector enters here; all desired states and opaque keys remain
-- private. The worker acquires native pins and marker locks before this call.
CREATE OR REPLACE FUNCTION public.publish_conversation_global_hours(tenant uuid,device_keys uuid[],bucket_starts timestamptz[])
RETURNS void LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $publish$
BEGIN
 PERFORM public.rebuild_conversation_globals(tenant,device_keys,bucket_starts);
END $publish$;
REVOKE ALL ON FUNCTION public.publish_conversation_global_hours(uuid,uuid[],timestamptz[]) FROM PUBLIC;
