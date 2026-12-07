CREATE OR REPLACE FUNCTION public.readmodel_account_refresh_keys(tenant uuid,current_identity_days integer,limit_count integer)
RETURNS TABLE(device_id uuid,bucket_start timestamptz,queued_at timestamptz)
-- Only fixed sixteen-way hash models are read here; no temporal source leaf.
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto AS $refresh$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF current_identity_days NOT BETWEEN 7 AND 1095 OR limit_count NOT BETWEEN 1 AND 500 THEN
  RAISE EXCEPTION 'invalid account refresh scope' USING ERRCODE='22023';
 END IF;
 RETURN QUERY WITH expiry AS (
  SELECT b.device_id,b.bucket_start,b.valid_until queued_at FROM public.readmodel_presence_account_buckets b
  WHERE b.organization_id=tenant AND b.valid_until<=statement_timestamp()
  AND NOT EXISTS(SELECT 1 FROM public.readmodel_work w WHERE w.organization_id=tenant AND w.device_id=b.device_id AND w.device_scoped AND w.family='shadow' AND w.bucket_start=b.bucket_start)
  ORDER BY b.valid_until,b.device_id,b.bucket_start LIMIT limit_count
 ), shorter AS (
  SELECT b.device_id,b.bucket_start,statement_timestamp() queued_at FROM public.readmodel_presence_account_buckets b
  WHERE b.organization_id=tenant AND b.identity_days>current_identity_days
  AND NOT EXISTS(SELECT 1 FROM public.readmodel_work w WHERE w.organization_id=tenant AND w.device_id=b.device_id AND w.device_scoped AND w.family='shadow' AND w.bucket_start=b.bucket_start)
  ORDER BY b.identity_days,b.device_id,b.bucket_start LIMIT limit_count
 ), longer AS (
  SELECT b.device_id,b.bucket_start,statement_timestamp() queued_at FROM public.readmodel_presence_account_buckets b
  WHERE b.organization_id=tenant AND b.identity_days<current_identity_days
  AND NOT EXISTS(SELECT 1 FROM public.readmodel_work w WHERE w.organization_id=tenant AND w.device_id=b.device_id AND w.device_scoped AND w.family='shadow' AND w.bucket_start=b.bucket_start)
  ORDER BY b.identity_days,b.device_id,b.bucket_start LIMIT limit_count
 ) SELECT d.device_id,d.bucket_start,min(d.queued_at) FROM (
  SELECT * FROM expiry UNION ALL SELECT * FROM shorter UNION ALL SELECT * FROM longer
 ) d GROUP BY d.device_id,d.bucket_start ORDER BY min(d.queued_at),d.device_id,d.bucket_start LIMIT limit_count;
END $refresh$;
REVOKE ALL ON FUNCTION public.readmodel_account_refresh_keys(uuid,integer,integer) FROM PUBLIC;
