-- Project only the diagnostic control and the existing inheritance switch.
-- The shared Go decoder remains responsible for types and ancestor precedence.
CREATE OR REPLACE FUNCTION public.readmodel_health_privacy_level(tenant uuid)
RETURNS TABLE(configuration jsonb,revision bigint)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog ROWS 1 AS $privacy$
DECLARE data jsonb; version bigint;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='health projection organization scope mismatch';
 END IF;
 SELECT p.configuration,p.revision INTO data,version FROM public.privacy_settings p WHERE p.organization_id=tenant;
 IF NOT FOUND THEN RETURN QUERY SELECT '{}'::jsonb,1::bigint; RETURN; END IF;
 IF jsonb_typeof(data) IS DISTINCT FROM 'object' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid health projection policy shape';
 END IF;
 RETURN QUERY SELECT jsonb_strip_nulls(jsonb_build_object('health_window_hours',data->'health_window_hours',
  'lock_descendants',data->'lock_descendants')),version;
END $privacy$;
REVOKE ALL ON FUNCTION public.readmodel_health_privacy_level(uuid) FROM PUBLIC;
