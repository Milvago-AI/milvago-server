DO $upgrade$
DECLARE tenant uuid; previous text:=current_setting('milvago.organization_id',true);
BEGIN
 IF EXISTS(SELECT 1 FROM public.rate_counters WHERE family=1 AND window_start=date_trunc('minute',clock_timestamp())) THEN
  FOR tenant IN SELECT id FROM public.organizations LOOP
   PERFORM set_config('milvago.organization_id',tenant::text,true);
   INSERT INTO public.device_rate_counters AS target(organization_id,device_id,route,window_start,hits)
   SELECT d.organization_id,d.id,r.route,c.window_start,c.hits
   FROM public.devices d CROSS JOIN public.device_rate_routes r
   JOIN public.rate_counters c ON c.family=1 AND c.window_start=date_trunc('minute',clock_timestamp())
    AND c.key_hash=sha256(convert_to(d.id::text||' '||r.route,'UTF8'))
   WHERE d.organization_id=tenant
   ON CONFLICT(organization_id,device_id,route) DO UPDATE
   SET window_start=excluded.window_start,hits=CASE WHEN target.window_start=excluded.window_start THEN greatest(target.hits,excluded.hits) ELSE excluded.hits END
   WHERE target.window_start<=excluded.window_start;
  END LOOP;
 END IF;
 PERFORM set_config('milvago.organization_id',coalesce(previous,''),true);
END $upgrade$;
