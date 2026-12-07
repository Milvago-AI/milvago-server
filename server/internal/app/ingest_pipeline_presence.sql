-- Presence touches no temporal relation and can reuse one plan per connection.
CREATE OR REPLACE FUNCTION public.ingest_pipeline_presence(uuid,uuid) RETURNS void
LANGUAGE plpgsql VOLATILE PARALLEL UNSAFE SECURITY INVOKER
SET search_path=pg_catalog SET plan_cache_mode=force_generic_plan
AS $pipeline$
BEGIN
 IF $1 IS DISTINCT FROM nullif(pg_catalog.current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'ingestion organization context mismatch' USING ERRCODE='42501';
 END IF;
 IF $2 IS NULL THEN
  RAISE EXCEPTION 'missing ingestion device' USING ERRCODE='22023';
 END IF;
 UPDATE public.devices SET last_seen=now() WHERE organization_id=$1 AND id=$2
  AND (last_seen IS NULL OR last_seen<=now()-interval '4 seconds' OR last_seen>now());
END
$pipeline$;
