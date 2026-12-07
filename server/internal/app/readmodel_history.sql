-- Closed UTC days do not age within the current day. Keep their device/key
-- sets once, while the rolling reader still evaluates both partial-day edges.
CREATE TABLE IF NOT EXISTS public.readmodel_presence_history_epochs (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations ON DELETE CASCADE,
 generation bigint NOT NULL CHECK(generation>0),
 writer_xid xid8 NOT NULL
);
CREATE TABLE IF NOT EXISTS public.readmodel_presence_history (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations ON DELETE CASCADE,
 current_build uuid,
 day_start timestamptz,
 retention_days integer CHECK(retention_days BETWEEN 1 AND 1095),
 identity_days integer CHECK(identity_days BETWEEN 7 AND 1095),
 generation bigint,
 built_xid xid8,
 valid_until timestamptz NOT NULL DEFAULT '-infinity'
);
CREATE TABLE IF NOT EXISTS public.readmodel_presence_history_rows (
 organization_id uuid NOT NULL REFERENCES public.readmodel_presence_history ON DELETE CASCADE,
 build uuid NOT NULL, device_id uuid NOT NULL, provider text NOT NULL,
 visits bigint NOT NULL CHECK(visits>=0), blocked bigint NOT NULL CHECK(blocked>=0),
 first_seen timestamptz NOT NULL, last_seen timestamptz NOT NULL,
 PRIMARY KEY(organization_id,build,device_id,provider),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS readmodel_presence_history_rows_device
 ON public.readmodel_presence_history_rows(organization_id,device_id);
CREATE TABLE IF NOT EXISTS public.readmodel_presence_history_keys (
 organization_id uuid NOT NULL REFERENCES public.readmodel_presence_history ON DELETE CASCADE,
 build uuid NOT NULL, device_id uuid NOT NULL, provider text NOT NULL,
 user_key text NOT NULL CHECK(user_key<>''), source_day timestamptz NOT NULL, last_seen timestamptz NOT NULL,
 PRIMARY KEY(organization_id,build,device_id,provider,user_key),
 FOREIGN KEY(organization_id,device_id,source_day,provider,user_key)
  REFERENCES public.readmodel_presence_account_days(organization_id,device_id,bucket_start,provider,user_key) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS readmodel_presence_history_keys_source
 ON public.readmodel_presence_history_keys(organization_id,device_id,source_day,provider,user_key);

DO $security$
DECLARE relation text;
BEGIN
 FOREACH relation IN ARRAY ARRAY['readmodel_presence_history_epochs','readmodel_presence_history','readmodel_presence_history_rows','readmodel_presence_history_keys'] LOOP
  EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',relation);
  EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY',relation);
  EXECUTE format('DROP POLICY IF EXISTS tenant ON public.%I',relation);
  EXECUTE format('CREATE POLICY tenant ON public.%I USING(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid) WITH CHECK(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid)',relation);
  EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC',relation);
 END LOOP;
END $security$;

CREATE OR REPLACE FUNCTION public.bump_presence_history(tenant uuid) RETURNS void
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path=pg_catalog AS $bump$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 -- One write per transaction normally suffices. A build inside this same
 -- transaction needs another invalidation if a subsequent mutation arrives.
 INSERT INTO public.readmodel_presence_history_epochs AS e(organization_id,generation,writer_xid)
 SELECT tenant,1,pg_current_xact_id() WHERE EXISTS(SELECT 1 FROM public.organizations o WHERE o.id=tenant)
 ON CONFLICT(organization_id) DO UPDATE SET generation=e.generation+1,writer_xid=excluded.writer_xid
 WHERE e.writer_xid<>excluded.writer_xid OR EXISTS(SELECT 1 FROM public.readmodel_presence_history h
  WHERE h.organization_id=tenant AND h.built_xid=excluded.writer_xid AND h.generation=e.generation);
END $bump$;
REVOKE ALL ON FUNCTION public.bump_presence_history(uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.current_presence_history(tenant uuid,data_days integer,identity_days integer) RETURNS uuid
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog AS $current$
DECLARE result uuid; today timestamptz:=date_trunc('day',statement_timestamp(),'UTC');
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN RETURN NULL; END IF;
 SELECT h.current_build INTO result FROM public.readmodel_presence_history h
 WHERE h.organization_id=tenant AND h.day_start=today
  AND h.retention_days=data_days AND h.identity_days=current_presence_history.identity_days
  AND h.generation=coalesce((SELECT e.generation FROM public.readmodel_presence_history_epochs e WHERE e.organization_id=tenant),0)
  AND h.valid_until>statement_timestamp()
  AND NOT EXISTS(SELECT 1 FROM generate_series(today-(least(31,data_days)-1)*interval '24 hours',today-interval '24 hours',interval '24 hours') d(day)
   WHERE NOT EXISTS(SELECT 1 FROM public.readmodel_backfills c WHERE c.organization_id=tenant AND c.model='presence_v2' AND c.completed AND c.day=(d.day AT TIME ZONE 'UTC')::date))
  AND NOT EXISTS(SELECT 1 FROM public.readmodel_work w WHERE w.organization_id=tenant
   AND w.device_scoped AND w.family='shadow' AND (w.dirty_models&1)<>0
   AND w.bucket_start>=today-(least(31,data_days)-1)*interval '24 hours' AND w.bucket_start<today);
 RETURN result;
END $current$;
REVOKE ALL ON FUNCTION public.current_presence_history(uuid,integer,integer) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.rebuild_presence_history(tenant uuid,data_days integer,identity_days integer) RETURNS boolean
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=force_custom_plan SET timezone='UTC' AS $build$
DECLARE today timestamptz:=date_trunc('day',statement_timestamp(),'UTC');
 full_from timestamptz; keys_from timestamptz; next_build uuid:=gen_random_uuid(); previous_build uuid; changed integer;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF data_days NOT BETWEEN 1 AND 1095 OR identity_days NOT BETWEEN 7 AND 1095 THEN
  RAISE EXCEPTION 'invalid presence history policy' USING ERRCODE='22023';
 END IF;
 IF data_days=1 OR public.current_presence_history(tenant,data_days,identity_days) IS NOT NULL THEN RETURN false; END IF;
 full_from:=today-(least(31,data_days)-1)*interval '24 hours';
 keys_from:=today-(least(31,data_days,identity_days)-1)*interval '24 hours';
 PERFORM 1 FROM public.organizations o WHERE o.id=tenant FOR KEY SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO public.readmodel_presence_history(organization_id) VALUES(tenant) ON CONFLICT DO NOTHING;
 SELECT h.current_build INTO previous_build FROM public.readmodel_presence_history h WHERE h.organization_id=tenant FOR UPDATE;
 IF public.current_presence_history(tenant,data_days,identity_days) IS NOT NULL THEN RETURN false; END IF;
 -- Staging never deletes an old child while acquiring new source FK locks.
 -- A separate, bounded transaction collects previous generations first.
 IF EXISTS(SELECT 1 FROM public.readmodel_presence_history_rows r WHERE r.organization_id=tenant AND r.build IS DISTINCT FROM previous_build)
  OR EXISTS(SELECT 1 FROM public.readmodel_presence_history_keys k WHERE k.organization_id=tenant AND k.build IS DISTINCT FROM previous_build) THEN RETURN false; END IF;
 WITH gate AS MATERIALIZED (
  SELECT coalesce((SELECT e.generation FROM public.readmodel_presence_history_epochs e WHERE e.organization_id=tenant),0) generation,
   least(today+interval '24 hours',
    coalesce((SELECT min(b.valid_until) FROM public.readmodel_presence_day_buckets b WHERE b.organization_id=tenant AND b.bucket_start>=full_from AND b.bucket_start<today),'infinity'),
    coalesce((SELECT min(b.valid_until) FROM public.readmodel_presence_account_day_buckets b WHERE b.organization_id=tenant AND b.bucket_start>=keys_from AND b.bucket_start<today),'infinity')) valid_until
  WHERE NOT EXISTS(SELECT 1 FROM generate_series(full_from,today-interval '24 hours',interval '24 hours') d(day)
    WHERE NOT EXISTS(SELECT 1 FROM public.readmodel_backfills c WHERE c.organization_id=tenant AND c.model='presence_v2' AND c.completed AND c.day=d.day::date))
   AND NOT EXISTS(SELECT 1 FROM public.readmodel_work w WHERE w.organization_id=tenant AND w.device_scoped AND w.family='shadow' AND (w.dirty_models&1)<>0 AND w.bucket_start>=full_from AND w.bucket_start<today)
   AND NOT EXISTS(SELECT 1 FROM public.readmodel_presence_day_buckets b WHERE b.organization_id=tenant AND b.bucket_start>=full_from AND b.bucket_start<today AND (b.retention_days<>data_days OR b.valid_until<=statement_timestamp()))
   AND NOT EXISTS(SELECT 1 FROM public.readmodel_presence_days r WHERE r.organization_id=tenant AND r.bucket_start>=full_from AND r.bucket_start<today AND (r.first_seen<r.bucket_start OR r.last_seen>=r.bucket_start+interval '24 hours'))
   AND NOT EXISTS(SELECT 1 FROM public.readmodel_presence_account_days k WHERE k.organization_id=tenant AND k.bucket_start>=keys_from AND k.bucket_start<today AND (k.last_seen<k.bucket_start OR k.last_seen>=k.bucket_start+interval '24 hours'))
   AND NOT EXISTS(SELECT 1 FROM public.readmodel_presence_day_buckets b LEFT JOIN public.readmodel_presence_account_day_buckets a
    ON (a.organization_id,a.device_id,a.bucket_start)=(b.organization_id,b.device_id,b.bucket_start)
    WHERE b.organization_id=tenant AND b.bucket_start>=keys_from AND b.bucket_start<today
     AND (a.organization_id IS NULL OR a.identity_days<>rebuild_presence_history.identity_days OR a.valid_until<=statement_timestamp()))
 ), rows AS (
  INSERT INTO public.readmodel_presence_history_rows(organization_id,build,device_id,provider,visits,blocked,first_seen,last_seen)
  SELECT tenant,next_build,r.device_id,r.provider,sum(r.visits),sum(r.blocked),min(r.first_seen),max(r.last_seen)
  FROM public.readmodel_presence_days r CROSS JOIN gate WHERE r.organization_id=tenant AND r.bucket_start>=full_from AND r.bucket_start<today GROUP BY r.device_id,r.provider
 ), keys AS (
  INSERT INTO public.readmodel_presence_history_keys(organization_id,build,device_id,provider,user_key,source_day,last_seen)
  SELECT tenant,next_build,k.device_id,k.provider,k.user_key,max(k.bucket_start),max(k.last_seen)
  FROM public.readmodel_presence_account_days k CROSS JOIN gate WHERE k.organization_id=tenant AND k.bucket_start>=keys_from AND k.bucket_start<today
  GROUP BY k.device_id,k.provider,k.user_key
 ) UPDATE public.readmodel_presence_history h SET current_build=next_build,day_start=today,retention_days=data_days,
  identity_days=rebuild_presence_history.identity_days,generation=g.generation,built_xid=pg_current_xact_id(),valid_until=g.valid_until
 FROM gate g WHERE h.organization_id=tenant;
 GET DIAGNOSTICS changed=ROW_COUNT;
 RETURN changed=1;
END $build$;
REVOKE ALL ON FUNCTION public.rebuild_presence_history(uuid,integer,integer) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.purge_presence_history(tenant uuid,maximum integer) RETURNS integer
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path=pg_catalog AS $purge$
DECLARE active uuid; removed integer; total integer;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF maximum NOT BETWEEN 1 AND 5000 THEN RAISE EXCEPTION 'invalid history collection limit' USING ERRCODE='22023'; END IF;
 -- Organization cascades acquire their parent first as well. Serialize two
 -- collectors, and leave a busy builder alone instead of waiting on its rows.
 PERFORM 1 FROM public.organizations o WHERE o.id=tenant FOR KEY SHARE;
 IF NOT FOUND THEN RETURN 0; END IF;
 SELECT h.current_build INTO active FROM public.readmodel_presence_history h WHERE h.organization_id=tenant FOR UPDATE SKIP LOCKED;
 IF NOT FOUND THEN RETURN 0; END IF;
 -- An obsolete active pointer must not retain aggregates indefinitely after a
 -- policy change or a stopped rebuild. The persistent header itself survives.
 UPDATE public.readmodel_presence_history h SET current_build=NULL,generation=NULL,built_xid=NULL,valid_until='-infinity'
 WHERE h.organization_id=tenant AND h.current_build IS NOT NULL
  AND (h.valid_until<=statement_timestamp() OR h.retention_days IS DISTINCT FROM
   (SELECT s.retention_days FROM public.settings s WHERE s.organization_id=tenant));
 IF FOUND THEN active:=NULL; END IF;
 WITH batch AS MATERIALIZED (SELECT r.ctid FROM public.readmodel_presence_history_keys r WHERE r.organization_id=tenant AND r.build IS DISTINCT FROM active LIMIT maximum FOR UPDATE)
 DELETE FROM public.readmodel_presence_history_keys r USING batch b WHERE r.ctid=b.ctid;
 GET DIAGNOSTICS total=ROW_COUNT;
 WITH batch AS MATERIALIZED (SELECT r.ctid FROM public.readmodel_presence_history_rows r WHERE r.organization_id=tenant AND r.build IS DISTINCT FROM active LIMIT maximum-total FOR UPDATE)
 DELETE FROM public.readmodel_presence_history_rows r USING batch b WHERE r.ctid=b.ctid;
 GET DIAGNOSTICS removed=ROW_COUNT;
 RETURN total+removed;
END $purge$;
REVOKE ALL ON FUNCTION public.purge_presence_history(uuid,integer) FROM PUBLIC;
