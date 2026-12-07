-- A PL/pgSQL fact entry checks this BEFORE its INSERT is planned and takes a
-- source root relation lock. This helper grants coordination, never identity
-- or source access; the enclosing serving transaction keeps its existing checks.
CREATE OR REPLACE FUNCTION public.try_conversation_global_ingest_scope(tenant uuid)
RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $scope$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='conversation source organization scope mismatch';
 END IF;
 IF EXISTS(SELECT 1 FROM public.conversation_global_retirement_intent i WHERE i.organization_id=tenant AND i.lease_until>clock_timestamp()) THEN
  RETURN public.conversation_global_locks_held(tenant,ARRAY[]::uuid[]);
 END IF;
 RETURN public.try_conversation_global_scope(tenant,false);
END $scope$;
REVOKE ALL ON FUNCTION public.try_conversation_global_ingest_scope(uuid) FROM PUBLIC;
