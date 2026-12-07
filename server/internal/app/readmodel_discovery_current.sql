CREATE TABLE IF NOT EXISTS public.readmodel_discovery_current_work (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 device_id uuid NOT NULL,
 device_scoped boolean NOT NULL DEFAULT true CHECK(device_scoped),
 family text NOT NULL DEFAULT 'discovery' CHECK(family='discovery'),
 bucket_start timestamptz NOT NULL DEFAULT '1970-01-01 00:00:00+00' CHECK(bucket_start='1970-01-01 00:00:00+00'::timestamptz),
 queued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 16),
 dirty_models smallint NOT NULL DEFAULT 3 CHECK(dirty_models=3),
 PRIMARY KEY(organization_id,device_id,device_scoped,family,bucket_start),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_discovery_current_work_due ON public.readmodel_discovery_current_work
 (organization_id,available_at,queued_at,device_id,device_scoped,family,bucket_start);

CREATE TABLE IF NOT EXISTS public.readmodel_discovery_current_buckets (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 device_id uuid NOT NULL,
 built_at timestamptz NOT NULL CHECK(isfinite(built_at)),
 valid_until timestamptz CHECK(valid_until IS NULL OR (isfinite(valid_until) AND valid_until>built_at)),
 source_rows bigint NOT NULL CHECK(source_rows BETWEEN 0 AND 60000),
 PRIMARY KEY(organization_id,device_id),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_discovery_current_expiry
 ON public.readmodel_discovery_current_buckets(organization_id,valid_until,device_id) WHERE valid_until IS NOT NULL;

-- No entity identifiers, evidence, display labels or private observation bodies
-- enter this projection. Device keys and precise times remain private metadata.
CREATE TABLE IF NOT EXISTS public.readmodel_discovery_current_rows (
 organization_id uuid NOT NULL,
 device_id uuid NOT NULL,
 application_id text NOT NULL CHECK(octet_length(application_id)<=800),
 scope text NOT NULL CHECK(octet_length(scope)<=800),
 observations bigint NOT NULL CHECK(observations BETWEEN 1 AND 60000),
 instances bigint NOT NULL CHECK(instances BETWEEN 1 AND observations),
 first_seen timestamptz NOT NULL,
 last_seen timestamptz NOT NULL,
 valid_until timestamptz NOT NULL,
 executed boolean NOT NULL, indication boolean NOT NULL,
 installed boolean NOT NULL, interface boolean NOT NULL,
 PRIMARY KEY(organization_id,device_id,application_id,scope),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.readmodel_discovery_current_buckets(organization_id,device_id) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_discovery_current_application
 ON public.readmodel_discovery_current_rows(organization_id,application_id,device_id,scope)
 INCLUDE(observations,instances,first_seen,last_seen,executed,indication,installed,interface);

CREATE TABLE IF NOT EXISTS public.readmodel_discovery_current_coverage (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations ON DELETE CASCADE,
 cursor_set boolean NOT NULL DEFAULT false,
 device_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
 completed boolean NOT NULL DEFAULT false
);

DO $discovery_current_storage$
DECLARE relation text; n integer; part text;
BEGIN
 FOREACH relation IN ARRAY ARRAY['readmodel_discovery_current_work','readmodel_discovery_current_buckets','readmodel_discovery_current_rows','readmodel_discovery_current_coverage'] LOOP
  EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',relation);
  EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY',relation);
  EXECUTE format('DROP POLICY IF EXISTS tenant ON public.%I',relation);
  EXECUTE format('CREATE POLICY tenant ON public.%I USING(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid) WITH CHECK(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid)',relation);
  EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC',relation);
  IF relation='readmodel_discovery_current_coverage' THEN CONTINUE; END IF;
  FOR n IN 0..15 LOOP
   part:=relation||'_h'||lpad(n::text,2,'0');
   EXECUTE format('CREATE TABLE IF NOT EXISTS milvago_storage.%I PARTITION OF public.%I FOR VALUES WITH(MODULUS 16,REMAINDER %s)',part,relation,n);
   EXECUTE format('ALTER TABLE milvago_storage.%I ENABLE ROW LEVEL SECURITY',part);
   EXECUTE format('ALTER TABLE milvago_storage.%I FORCE ROW LEVEL SECURITY',part);
   EXECUTE format('REVOKE ALL ON milvago_storage.%I FROM PUBLIC',part);
  END LOOP;
 END LOOP;
END $discovery_current_storage$;

CREATE OR REPLACE FUNCTION public.queue_discovery_current_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off SET TimeZone='UTC' AS $discovery_queue$
DECLARE source record; mutation integer; mutations integer; old_tenant uuid; old_device uuid;
BEGIN
 IF TG_NARGS<>0 OR TG_OP NOT IN('INSERT','UPDATE','DELETE') OR NOT(
  TG_RELID=ANY(ARRAY['public.discovery_identifications'::regclass,'public.discovery_events'::regclass])
  OR EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=TG_RELID AND inhparent='public.discovery_events'::regclass)) THEN
  RAISE EXCEPTION 'unsupported current discovery source' USING ERRCODE='22023';
 END IF;
 IF TG_OP='UPDATE' AND TG_RELID='public.discovery_identifications'::regclass THEN
  IF (OLD.organization_id,OLD.device_id,OLD.application_id,OLD.scope,OLD.entity_id,OLD.state,OLD.first_seen,OLD.last_seen,OLD.expires_at)
   IS NOT DISTINCT FROM
   (NEW.organization_id,NEW.device_id,NEW.application_id,NEW.scope,NEW.entity_id,NEW.state,NEW.first_seen,NEW.last_seen,NEW.expires_at) THEN RETURN NEW; END IF;
 END IF;
 mutations:=CASE WHEN TG_OP='UPDATE' THEN 2 ELSE 1 END;
 FOR mutation IN 1..mutations LOOP
  IF TG_OP='DELETE' OR (TG_OP='UPDATE' AND mutation=1) THEN source:=OLD; ELSE source:=NEW; END IF;
  IF mutation=2 AND (source.organization_id,source.device_id) IS NOT DISTINCT FROM (old_tenant,old_device) THEN CONTINUE; END IF;
  old_tenant:=source.organization_id;old_device:=source.device_id;
  IF NOT EXISTS(SELECT 1 FROM public.organizations o WHERE o.id=source.organization_id)
  OR NOT EXISTS(SELECT 1 FROM public.devices d WHERE d.organization_id=source.organization_id AND d.id=source.device_id) THEN CONTINUE; END IF;
  -- One stable marker covers the whole current device state. An event-hour
  -- marker cannot fence updates to the same state from another report hour.
  INSERT INTO public.readmodel_discovery_current_work(organization_id,device_id)
  VALUES(source.organization_id,source.device_id)
  ON CONFLICT ON CONSTRAINT readmodel_discovery_current_work_pkey
  DO UPDATE SET dirty_models=3 WHERE readmodel_discovery_current_work.dirty_models<>3;
 END LOOP;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $discovery_queue$;

CREATE OR REPLACE FUNCTION public.require_discovery_current_producer() RETURNS void
LANGUAGE plpgsql STABLE SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off SET TimeZone='UTC' AS $discovery_producer$
BEGIN
 IF (SELECT count(*) FROM pg_trigger t WHERE t.tgrelid=ANY(ARRAY['public.discovery_identifications'::regclass,'public.discovery_events'::regclass])
 AND t.tgname='queue_discovery_current_change' AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=29
 AND t.tgnargs=0 AND t.tgfoid='public.queue_discovery_current_change()'::regprocedure
 AND t.tgargs=''::bytea AND t.tgqual IS NULL AND NOT t.tgdeferrable)<>2 THEN
  RAISE EXCEPTION 'current discovery producer is unavailable' USING ERRCODE='55000';
 END IF;
END $discovery_producer$;

CREATE OR REPLACE FUNCTION public.publish_discovery_current_devices(tenant uuid,devices uuid[]) RETURNS void
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $discovery_publish$
DECLARE n integer:=cardinality(devices); markers integer; rows_count bigint; bytes_count bigint; wide boolean;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'current discovery publication scope mismatch' USING ERRCODE='42501';
 END IF;
 PERFORM public.require_discovery_current_producer();
 IF n NOT BETWEEN 1 AND 64 OR array_ndims(devices)<>1 OR array_lower(devices,1)<>1
 OR EXISTS(SELECT 1 FROM unnest(devices) d(id) WHERE id IS NULL)
 OR (SELECT count(DISTINCT id) FROM unnest(devices) d(id))<>n THEN
  RAISE EXCEPTION 'invalid current discovery publication scope' USING ERRCODE='22023';
 END IF;
 PERFORM public.readmodel_lock_parents(tenant);
 PERFORM public.readmodel_lock_devices(tenant,devices,false);
 PERFORM 1 FROM public.readmodel_discovery_current_work w WHERE w.organization_id=tenant AND w.device_id=ANY(devices)
 ORDER BY w.device_id FOR UPDATE NOWAIT;
 GET DIAGNOSTICS markers=ROW_COUNT;
 IF markers<>n THEN RAISE EXCEPTION 'current discovery publication requires every marker' USING ERRCODE='55000'; END IF;
 SELECT count(*),coalesce(sum(octet_length(i.application_id)+octet_length(i.scope)+octet_length(i.entity_id)+octet_length(i.state)+96),0),
 coalesce(bool_or(octet_length(i.application_id)>800 OR octet_length(i.scope)>800),false)
 INTO rows_count,bytes_count,wide FROM (
  SELECT i.application_id,i.scope,i.entity_id,i.state FROM unnest(devices) d(id)
  CROSS JOIN LATERAL(SELECT application_id,scope,entity_id,state FROM public.discovery_identifications i
   WHERE i.organization_id=tenant AND i.device_id=d.id AND i.expires_at>statement_timestamp() OFFSET 0) i LIMIT 60001) i;
 IF rows_count>60000 OR bytes_count>8388608 OR wide THEN
  RAISE EXCEPTION 'current discovery source batch exceeds its bound' USING ERRCODE='54000';
 END IF;
 INSERT INTO public.readmodel_discovery_current_buckets(organization_id,device_id,built_at,source_rows)
 SELECT tenant,id,statement_timestamp(),0 FROM unnest(devices) d(id)
 ON CONFLICT(organization_id,device_id) DO UPDATE SET built_at=excluded.built_at,source_rows=0,valid_until=NULL;
 DELETE FROM public.readmodel_discovery_current_rows WHERE organization_id=tenant AND device_id=ANY(devices);
 INSERT INTO public.readmodel_discovery_current_rows
 (organization_id,device_id,application_id,scope,observations,instances,first_seen,last_seen,valid_until,executed,indication,installed,interface)
 SELECT tenant,d.id,i.application_id,i.scope,count(*),count(DISTINCT i.entity_id),min(i.first_seen),max(i.last_seen),min(i.expires_at),
 bool_or(i.state='executed'),bool_or(i.state='indication'),bool_or(i.state='installed'),bool_or(i.state='interface_recognized')
 FROM unnest(devices) d(id) CROSS JOIN LATERAL(SELECT i.application_id,i.scope,i.entity_id,i.state,i.first_seen,i.last_seen,i.expires_at FROM public.discovery_identifications i
  WHERE i.organization_id=tenant AND i.device_id=d.id AND i.expires_at>statement_timestamp() OFFSET 0) i
 GROUP BY d.id,i.application_id,i.scope;
 UPDATE public.readmodel_discovery_current_buckets b SET
 source_rows=coalesce((SELECT sum(r.observations) FROM public.readmodel_discovery_current_rows r WHERE r.organization_id=tenant AND r.device_id=b.device_id),0),
 valid_until=(SELECT CASE WHEN isfinite(min(r.valid_until)) THEN min(r.valid_until) END FROM public.readmodel_discovery_current_rows r
  WHERE r.organization_id=tenant AND r.device_id=b.device_id)
 WHERE b.organization_id=tenant AND b.device_id=ANY(devices);
END $discovery_publish$;

CREATE OR REPLACE FUNCTION public.maintain_discovery_current(tenant uuid,maximum integer)
RETURNS TABLE(roots integer,queued bigint,completed boolean)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $discovery_maintain$
DECLARE checkpoint public.readmodel_discovery_current_coverage; selected uuid[]; due uuid[]; keys uuid[];
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'current discovery maintenance scope mismatch' USING ERRCODE='42501';
 END IF;
 PERFORM public.require_discovery_current_producer();
 IF maximum NOT BETWEEN 1 AND 64 THEN RAISE EXCEPTION 'invalid current discovery maintenance bound' USING ERRCODE='22023'; END IF;
 PERFORM public.readmodel_lock_parents(tenant);
 INSERT INTO public.readmodel_discovery_current_coverage(organization_id) VALUES(tenant) ON CONFLICT DO NOTHING;
 SELECT c.* INTO checkpoint FROM public.readmodel_discovery_current_coverage c WHERE c.organization_id=tenant FOR UPDATE SKIP LOCKED;
 roots:=0;queued:=0;completed:=false;
 IF NOT FOUND THEN RETURN NEXT;RETURN; END IF;
 IF NOT checkpoint.completed THEN
  SELECT array_agg(id ORDER BY id) INTO selected FROM (SELECT d.id FROM public.devices d WHERE d.organization_id=tenant
   AND (NOT checkpoint.cursor_set OR d.id>checkpoint.device_id) ORDER BY d.id LIMIT maximum) d;
  roots:=coalesce(cardinality(selected),0);checkpoint.completed:=roots<maximum;
  IF roots>0 THEN checkpoint.device_id:=selected[roots];checkpoint.cursor_set:=true; END IF;
 END IF;
 -- Do not lock headers before markers: publication holds the opposite order.
 -- A duplicate expiry enqueue is harmless and remains bounded.
 SELECT array_agg(device_id ORDER BY device_id) INTO due FROM (
  SELECT b.device_id FROM public.readmodel_discovery_current_buckets b WHERE b.organization_id=tenant AND b.valid_until<=statement_timestamp()
  ORDER BY b.valid_until,b.device_id LIMIT maximum) d;
 SELECT array_agg(id ORDER BY id) INTO keys FROM (SELECT DISTINCT id FROM unnest(coalesce(selected,'{}'::uuid[])||coalesce(due,'{}'::uuid[])) d(id)) d;
 IF cardinality(keys)>0 THEN
  SELECT array_agg(id ORDER BY id) INTO keys FROM public.readmodel_lock_devices(tenant,keys,false) d(id);
  INSERT INTO public.readmodel_discovery_current_work(organization_id,device_id)
  SELECT tenant,id FROM unnest(keys) d(id) ORDER BY id ON CONFLICT ON CONSTRAINT readmodel_discovery_current_work_pkey
  DO UPDATE SET dirty_models=3 WHERE readmodel_discovery_current_work.dirty_models<>3;
  GET DIAGNOSTICS queued=ROW_COUNT;
 END IF;
 UPDATE public.readmodel_discovery_current_coverage c SET device_id=checkpoint.device_id,cursor_set=checkpoint.cursor_set,completed=checkpoint.completed
 WHERE c.organization_id=tenant;
 completed:=checkpoint.completed;RETURN NEXT;
END $discovery_maintain$;

CREATE OR REPLACE FUNCTION public.read_discovery_current_scopes(tenant uuid,applications text[],all_applications boolean)
RETURNS TABLE(application_id text,device_id uuid,scope text,observations bigint,instances bigint,first_seen timestamptz,last_seen timestamptz,
 executed boolean,indication boolean,installed boolean,interface boolean)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $discovery_read$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'current discovery read scope mismatch' USING ERRCODE='42501';
 END IF;
 PERFORM public.require_discovery_current_producer();
 IF cardinality(applications)>101 OR (cardinality(applications)>0 AND (array_ndims(applications)<>1 OR array_lower(applications,1)<>1))
 OR EXISTS(SELECT 1 FROM unnest(applications) a(id) WHERE id IS NULL) THEN
  RAISE EXCEPTION 'invalid current discovery read bound' USING ERRCODE='22023';
 END IF;
 IF NOT all_applications AND cardinality(applications)=0 THEN RETURN; END IF;
 RETURN QUERY WITH usable AS MATERIALIZED (
  SELECT b.device_id FROM public.readmodel_discovery_current_buckets b WHERE b.organization_id=tenant
  AND b.built_at<=transaction_timestamp() AND (b.valid_until IS NULL OR b.valid_until>transaction_timestamp())
  AND NOT EXISTS(SELECT 1 FROM public.readmodel_discovery_current_work w WHERE w.organization_id=tenant AND w.device_id=b.device_id)),
 raw_devices AS MATERIALIZED(SELECT d.id FROM public.devices d WHERE d.organization_id=tenant
  AND NOT EXISTS(SELECT 1 FROM usable u WHERE u.device_id=d.id))
 SELECT r.application_id,r.device_id,r.scope,r.observations,r.instances,r.first_seen,r.last_seen,r.executed,r.indication,r.installed,r.interface
 FROM public.readmodel_discovery_current_rows r JOIN usable u ON u.device_id=r.device_id
 WHERE r.organization_id=tenant AND (all_applications OR r.application_id=ANY(applications))
 UNION ALL
 SELECT i.application_id,d.id,i.scope,count(*),count(DISTINCT i.entity_id),min(i.first_seen),max(i.last_seen),
 bool_or(i.state='executed'),bool_or(i.state='indication'),bool_or(i.state='installed'),bool_or(i.state='interface_recognized')
 FROM raw_devices d CROSS JOIN LATERAL(SELECT i.application_id,i.scope,i.entity_id,i.state,i.first_seen,i.last_seen,i.expires_at FROM public.discovery_identifications i
  WHERE i.organization_id=tenant AND i.device_id=d.id AND i.expires_at>transaction_timestamp()
  AND (all_applications OR i.application_id=ANY(applications)) OFFSET 0) i
 GROUP BY i.application_id,d.id,i.scope;
END $discovery_read$;

CREATE OR REPLACE FUNCTION public.read_discovery_current_keys(tenant uuid,after_key text,query text,maximum integer)
RETURNS TABLE(application_id text)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $discovery_keys$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'current discovery key scope mismatch' USING ERRCODE='42501';
 END IF;
 PERFORM public.require_discovery_current_producer();
 IF maximum NOT BETWEEN 1 AND 101 OR octet_length(after_key)>200 OR octet_length(query)>120 THEN
  RAISE EXCEPTION 'invalid current discovery key bound' USING ERRCODE='22023';
 END IF;
 RETURN QUERY WITH RECURSIVE usable AS MATERIALIZED (
  SELECT b.device_id FROM public.readmodel_discovery_current_buckets b WHERE b.organization_id=tenant
  AND b.built_at<=transaction_timestamp() AND (b.valid_until IS NULL OR b.valid_until>transaction_timestamp())
  AND NOT EXISTS(SELECT 1 FROM public.readmodel_discovery_current_work w WHERE w.organization_id=tenant AND w.device_id=b.device_id)),
 raw_devices AS MATERIALIZED(SELECT d.id FROM public.devices d WHERE d.organization_id=tenant
  AND NOT EXISTS(SELECT 1 FROM usable u WHERE u.device_id=d.id)),
 cached AS (
  (SELECT r.application_id,1 ordinal FROM public.readmodel_discovery_current_rows r WHERE r.organization_id=tenant
   AND r.application_id>after_key AND strpos(lower(r.application_id),lower(query))>0
   AND EXISTS(SELECT 1 FROM usable u WHERE u.device_id=r.device_id) ORDER BY r.application_id LIMIT 1)
  UNION ALL
  SELECT next.application_id,previous.ordinal+1 FROM cached previous CROSS JOIN LATERAL(
   SELECT r.application_id FROM public.readmodel_discovery_current_rows r WHERE r.organization_id=tenant
   AND r.application_id>previous.application_id AND strpos(lower(r.application_id),lower(query))>0
   AND EXISTS(SELECT 1 FROM usable u WHERE u.device_id=r.device_id) ORDER BY r.application_id LIMIT 1) next
  WHERE previous.ordinal<maximum),
 raw_keys AS (SELECT DISTINCT i.application_id FROM raw_devices d CROSS JOIN LATERAL(
  SELECT i.application_id FROM public.discovery_identifications i WHERE i.organization_id=tenant AND i.device_id=d.id
  AND i.expires_at>transaction_timestamp() AND i.application_id>after_key AND strpos(lower(i.application_id),lower(query))>0 OFFSET 0) i
  ORDER BY i.application_id LIMIT maximum)
 SELECT selected.application_id FROM(SELECT c.application_id FROM cached c UNION SELECT r.application_id FROM raw_keys r) selected
 ORDER BY selected.application_id LIMIT maximum;
END $discovery_keys$;

REVOKE ALL ON FUNCTION public.queue_discovery_current_change(),public.require_discovery_current_producer(),
 public.publish_discovery_current_devices(uuid,uuid[]),public.maintain_discovery_current(uuid,integer),
 public.read_discovery_current_scopes(uuid,text[],boolean),public.read_discovery_current_keys(uuid,text,text,integer) FROM PUBLIC;
