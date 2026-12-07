CREATE TABLE IF NOT EXISTS public.health_provider_observations (
 organization_id uuid NOT NULL,device_id uuid NOT NULL,report_id uuid NOT NULL,
 received_at timestamptz NOT NULL CHECK(isfinite(received_at)),
 provider text NOT NULL CHECK(provider ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
 revision bigint NOT NULL CHECK(revision>=0),
 window_end timestamptz NOT NULL CHECK(isfinite(window_end)),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 until_at timestamptz NOT NULL CHECK(isfinite(until_at) AND until_at<=expires_at AND until_at<=window_end+interval '336 hours'),
 navigations bigint NOT NULL CHECK(navigations BETWEEN 0 AND 1000000),
 network bigint NOT NULL CHECK(network BETWEEN 0 AND 1000000),
 dom bigint NOT NULL CHECK(dom BETWEEN 0 AND 1000000),
 responses bigint NOT NULL CHECK(responses BETWEEN 0 AND 1000000),
 generation bigint NOT NULL DEFAULT 0 CHECK(generation>=0),
 stream smallint NOT NULL DEFAULT 0 CHECK(stream IN (0,1,2)),
 transition_at timestamptz NOT NULL DEFAULT 'infinity'::timestamptz,
 CHECK((generation=0 AND stream=0 AND transition_at='infinity'::timestamptz)
 OR (generation>0 AND isfinite(transition_at))),
 window_start timestamptz CHECK(isfinite(window_start) AND window_start<=window_end),
 PRIMARY KEY(organization_id,device_id,report_id,received_at,provider),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
ALTER TABLE public.health_provider_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.health_provider_observations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.health_provider_observations;
CREATE POLICY tenant ON public.health_provider_observations
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.health_provider_observations FROM PUBLIC;
DO $leaves$
DECLARE part text;n integer;
BEGIN
 FOR n IN 0..15 LOOP
  part:='health_provider_observations_h'||lpad(n::text,2,'0');
  EXECUTE format('CREATE TABLE IF NOT EXISTS milvago_storage.%I PARTITION OF public.health_provider_observations FOR VALUES WITH (MODULUS 16, REMAINDER %s)',part,n);
  EXECUTE format('ALTER TABLE milvago_storage.%I ENABLE ROW LEVEL SECURITY',part);
  EXECUTE format('ALTER TABLE milvago_storage.%I FORCE ROW LEVEL SECURITY',part);
  EXECUTE format('REVOKE ALL ON milvago_storage.%I FROM PUBLIC',part);
 END LOOP;
END $leaves$;
CREATE INDEX IF NOT EXISTS health_provider_observations_retirement
 ON public.health_provider_observations(organization_id,received_at,device_id,report_id,provider);
CREATE INDEX IF NOT EXISTS health_provider_observations_expiry
 ON public.health_provider_observations(organization_id,until_at,device_id,report_id,received_at,provider);
CREATE INDEX IF NOT EXISTS health_provider_observations_transition
 ON public.health_provider_observations(organization_id,transition_at,device_id,report_id,received_at,provider);
CREATE INDEX IF NOT EXISTS health_provider_observations_generation
 ON public.health_provider_observations(organization_id,generation,device_id,report_id,received_at,provider);
CREATE INDEX IF NOT EXISTS health_provider_observations_history
 ON public.health_provider_observations(organization_id,window_end,device_id,report_id,received_at,provider)
 INCLUDE(window_start,expires_at,until_at,revision,navigations,network,dom,responses);

-- The checked publisher already owns sorted devices, exact hours and source
-- KEY SHARE pins. Keep normalized provider rows in the same publication commit.
CREATE OR REPLACE FUNCTION public.replace_health_provider_observations(tenant uuid,keys jsonb,day_start timestamptz)
RETURNS bigint LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $replace$
DECLARE invalid boolean; needs_replacement boolean; inserted bigint; active_generation bigint:=0;
 window_hours integer; data_days integer; business_floor timestamptz;
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 IF jsonb_typeof(keys)<>'array' OR pg_column_size(keys)>16384 OR NOT isfinite(day_start)
  OR day_start<>date_trunc('day',day_start,'UTC') THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid health provider replacement page';
 END IF;
 IF jsonb_array_length(keys)>48 THEN
  RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='health provider replacement exceeds its report bound';
 END IF;
 LOCK TABLE public.health_provider_observations IN ROW EXCLUSIVE MODE NOWAIT;
 IF to_regprocedure('public.require_health_provider_observation_writers()') IS NOT NULL THEN
  active_generation:=public.require_health_provider_epoch_lock(tenant);
  PERFORM public.require_health_provider_observation_writers();
  SELECT e.window_hours,e.data_days,e.business_floor INTO STRICT window_hours,data_days,business_floor
  FROM public.health_provider_epochs e WHERE e.organization_id=tenant AND e.generation=active_generation;
 ELSIF EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f' AND (confrelid='public.health_provider_observations'::regclass
 OR confrelid IN(SELECT inhrelid FROM pg_inherits WHERE inhparent='public.health_provider_observations'::regclass)))
  OR EXISTS(SELECT 1 FROM pg_trigger WHERE NOT tgisinternal AND (tgrelid='public.health_provider_observations'::regclass
 OR tgrelid IN(SELECT inhrelid FROM pg_inherits WHERE inhparent='public.health_provider_observations'::regclass))) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='health provider replacement has unsupported dependent artifacts';
 END IF;
 SELECT coalesce(bool_or(n>128),false),coalesce(bool_or(n>0),false)
 INTO invalid,needs_replacement FROM jsonb_to_recordset(keys) k(device uuid,id uuid,at timestamptz)
 CROSS JOIN LATERAL(SELECT count(*) n FROM(SELECT 1 FROM public.health_provider_observations c
 WHERE c.organization_id=tenant AND c.device_id=k.device AND c.report_id=k.id AND c.received_at=k.at LIMIT 129) bounded) existing;
 IF invalid THEN RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='retained health provider report exceeds its bound'; END IF;
 -- The active epoch lease excludes another publisher for this tenant.
 -- Legacy callers without that lease still execute the original deletion.
 IF active_generation=0 OR needs_replacement THEN
  DELETE FROM public.health_provider_observations c USING jsonb_to_recordset(keys) k(device uuid,id uuid,at timestamptz)
  WHERE c.organization_id=tenant AND c.device_id=k.device AND c.report_id=k.id AND c.received_at=k.at;
 END IF;
 IF active_generation>0 THEN
 -- The full cache inserts its final classified tuple once. Transition hooks
 -- publish its exact contribution without a second heap/index rewrite.
 INSERT INTO public.health_provider_observations(organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,
 navigations,network,dom,responses,window_start,generation,stream,transition_at)
 SELECT tenant,k.device,k.id,k.at,c.provider,c.revision,h.window_end,h.expiry,
 least(h.expiry,h.window_end+interval '336 hours'),c.navigations,c.network,c.dom,c.responses,h.window_start,
 active_generation,s.stream,s.transition_at
 FROM jsonb_to_recordset(keys) k(device uuid,id uuid,at timestamptz)
 CROSS JOIN LATERAL(SELECT h.payload,h.window_start,h.window_end,coalesce(h.expires_at,h.received_at+interval '30 days') expiry
 FROM public.detector_health h WHERE h.organization_id=tenant AND h.device_id=k.device AND h.id=k.id AND h.received_at=k.at
 AND h.received_at>=day_start AND h.received_at<day_start+interval '24 hours' LIMIT 1) h
 LEFT JOIN LATERAL public.health_provider_state(k.at,h.window_end,h.expiry,least(h.expiry,h.window_end+interval '336 hours'),
 coalesce(business_floor,'-infinity'::timestamptz),window_hours,data_days,statement_timestamp()) s ON true
 CROSS JOIN LATERAL public.health_provider_counters(h.payload) c
 WHERE h.window_end>statement_timestamp()-interval '336 hours' AND h.expiry>statement_timestamp()
 AND k.at>=(SELECT public.conversation_retained_after());
 GET DIAGNOSTICS inserted=ROW_COUNT;
 ELSE
 INSERT INTO public.health_provider_observations(organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses,window_start)
 SELECT tenant,k.device,k.id,k.at,c.provider,c.revision,h.window_end,h.expiry,
 least(h.expiry,h.window_end+interval '336 hours'),c.navigations,c.network,c.dom,c.responses,h.window_start
 FROM jsonb_to_recordset(keys) k(device uuid,id uuid,at timestamptz)
 CROSS JOIN LATERAL(SELECT h.payload,h.window_start,h.window_end,coalesce(h.expires_at,h.received_at+interval '30 days') expiry
 FROM public.detector_health h WHERE h.organization_id=tenant AND h.device_id=k.device AND h.id=k.id AND h.received_at=k.at
 AND h.received_at>=day_start AND h.received_at<day_start+interval '24 hours' LIMIT 1) h
 CROSS JOIN LATERAL public.health_provider_counters(h.payload) c
 WHERE h.window_end>statement_timestamp()-interval '336 hours' AND h.expiry>statement_timestamp()
 AND k.at>=(SELECT public.conversation_retained_after());
 GET DIAGNOSTICS inserted=ROW_COUNT;
 END IF;
 IF inserted>jsonb_array_length(keys)*128 THEN
  RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='health provider replacement exceeded its row bound';
 END IF;
 RETURN inserted;
END $replace$;
REVOKE ALL ON FUNCTION public.replace_health_provider_observations(uuid,jsonb,timestamptz) FROM PUBLIC;
