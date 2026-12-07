-- These coordinators do not authorize a device or read source data. Acquire the
-- organization coordinator after privacy/parent pins, then pin verified devices
-- KEY SHARE before claiming their individual coordinators.
CREATE TABLE IF NOT EXISTS public.conversation_global_retirement_intent (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations(id) ON DELETE CASCADE,
 lease_token uuid NOT NULL,
 lease_until timestamptz NOT NULL CHECK(isfinite(lease_until))
);
ALTER TABLE public.conversation_global_retirement_intent ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.conversation_global_retirement_intent FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.conversation_global_retirement_intent;
CREATE POLICY tenant ON public.conversation_global_retirement_intent
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.conversation_global_retirement_intent FROM PUBLIC;

-- Commit this short, owner-only request before waiting for the exclusive scope.
-- Its fixed lease spans bounded publisher transactions and survives a failed
-- 500ms lock attempt, but an abandoned maintainer cannot freeze publication forever.
CREATE OR REPLACE FUNCTION public.request_conversation_global_retirement(tenant uuid,lease uuid)
RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $intent$
DECLARE changed bigint;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'global conversation organization scope mismatch' USING ERRCODE='42501';
 END IF;
 INSERT INTO public.conversation_global_retirement_intent AS existing(organization_id,lease_token,lease_until)
 VALUES(tenant,lease,clock_timestamp()+interval '30 seconds')
 ON CONFLICT(organization_id) DO UPDATE SET lease_token=excluded.lease_token,lease_until=excluded.lease_until
 WHERE existing.lease_token=excluded.lease_token OR existing.lease_until<=clock_timestamp();
 GET DIAGNOSTICS changed=ROW_COUNT;
 RETURN changed=1;
END $intent$;

CREATE OR REPLACE FUNCTION public.release_conversation_global_retirement(tenant uuid,lease uuid)
RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $release$
DECLARE changed bigint;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'global conversation organization scope mismatch' USING ERRCODE='42501';
 END IF;
 DELETE FROM public.conversation_global_retirement_intent WHERE organization_id=tenant AND lease_token=lease;
 GET DIAGNOSTICS changed=ROW_COUNT;
 RETURN changed=1;
END $release$;

CREATE OR REPLACE FUNCTION public.conversation_global_locks_held(tenant uuid,device_keys uuid[])
RETURNS boolean LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $held$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'global conversation organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF cardinality(device_keys)>128 OR (cardinality(device_keys)>0 AND
  (array_ndims(device_keys)<>1 OR array_lower(device_keys,1)<>1))
  OR EXISTS(SELECT 1 FROM unnest(device_keys) d(id) WHERE d.id IS NULL) THEN
  RAISE EXCEPTION 'invalid global conversation lock scope' USING ERRCODE='22023';
 END IF;
 -- Owner-only publication can inspect this backend's locks directly. A
 -- restricted coordinator keeps the same privileges and uses the catalog.
 IF pg_catalog.has_function_privilege(pg_catalog.to_regprocedure(
     'pg_catalog.milvago_advisory_lock_held(bigint,boolean)'),'EXECUTE') THEN
  RETURN (WITH required AS MATERIALIZED (
   SELECT hashtextextended('milvago.global-conversation/org/'||tenant::text,0) AS key,true AS allow_shared
   UNION ALL SELECT hashtextextended('milvago.global-conversation/device/'||tenant::text||'/'||d.id::text,0),false
   FROM unnest(device_keys) d(id)
  ) SELECT bool_and(pg_catalog.milvago_advisory_lock_held(key,allow_shared)) FROM required);
 END IF;
 RETURN (WITH required AS MATERIALIZED (
  SELECT hashtextextended('milvago.global-conversation/org/'||tenant::text,0) AS key,false AS require_exclusive
  UNION ALL SELECT hashtextextended('milvago.global-conversation/device/'||tenant::text||'/'||d.id::text,0),true
  FROM unnest(device_keys) d(id)
 ), held AS MATERIALIZED (
  SELECT classid,objid,mode FROM pg_locks WHERE locktype='advisory' AND pid=pg_backend_pid() AND granted AND objsubid=1
  AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
 ) SELECT bool_and(EXISTS(SELECT 1 FROM held h
  WHERE h.classid=((r.key>>32)&4294967295)::oid AND h.objid=(r.key&4294967295)::oid
  AND (h.mode='ExclusiveLock' OR (NOT r.require_exclusive AND h.mode='ShareLock')))) FROM required r);
END $held$;

CREATE OR REPLACE FUNCTION public.try_conversation_global_scope(tenant uuid,want_exclusive boolean)
RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $scope$
DECLARE key bigint;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'global conversation organization scope mismatch' USING ERRCODE='42501';
 END IF;
 key:=hashtextextended('milvago.global-conversation/org/'||tenant::text,0);
 IF want_exclusive THEN RETURN pg_try_advisory_xact_lock(key); END IF;
 IF EXISTS(SELECT 1 FROM public.conversation_global_retirement_intent WHERE organization_id=tenant AND lease_until>clock_timestamp()) THEN RETURN false; END IF;
 IF NOT pg_try_advisory_xact_lock_shared(key) THEN RETURN false; END IF;
 -- A newly committed intent can race the first check. A declined caller must
 -- end its transaction, releasing the shared lock it briefly obtained here.
 RETURN NOT EXISTS(SELECT 1 FROM public.conversation_global_retirement_intent WHERE organization_id=tenant AND lease_until>clock_timestamp());
END $scope$;

-- A queued exclusive waiter stops fresh shared publishers from overtaking
-- retirement. Pure repeated TRY calls cannot establish that progress property.
CREATE OR REPLACE FUNCTION public.lock_conversation_global_retirement(tenant uuid)
RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $retire$
DECLARE key bigint; previous_timeout text; timeout_ms integer; acquired boolean:=true;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'global conversation organization scope mismatch' USING ERRCODE='42501';
 END IF;
 key:=hashtextextended('milvago.global-conversation/org/'||tenant::text,0);
 IF pg_try_advisory_xact_lock(key) THEN RETURN true; END IF;
 previous_timeout:=current_setting('lock_timeout');
 SELECT setting::integer INTO timeout_ms FROM pg_settings WHERE name='lock_timeout';
 IF timeout_ms=0 OR timeout_ms>500 THEN PERFORM set_config('lock_timeout','500ms',true); END IF;
 BEGIN
  PERFORM pg_advisory_xact_lock(key);
 EXCEPTION WHEN lock_not_available THEN
  acquired:=false;
 END;
 PERFORM set_config('lock_timeout',previous_timeout,true);
 RETURN acquired;
END $retire$;

CREATE OR REPLACE FUNCTION public.try_conversation_global_devices(tenant uuid,device_keys uuid[],maximum integer)
RETURNS SETOF uuid LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto ROWS 64 AS $devices$
DECLARE device_key uuid; claimed integer:=0;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'global conversation organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF maximum NOT BETWEEN 1 AND 64 OR cardinality(device_keys) NOT BETWEEN 1 AND 128
  OR array_ndims(device_keys)<>1 OR array_lower(device_keys,1)<>1
  OR EXISTS(SELECT 1 FROM unnest(device_keys) d(id) WHERE d.id IS NULL)
  OR (SELECT count(DISTINCT d.id) FROM unnest(device_keys) d(id))<>cardinality(device_keys) THEN
  RAISE EXCEPTION 'invalid global conversation lock batch' USING ERRCODE='22023';
 END IF;
 IF NOT coalesce(public.conversation_global_locks_held(tenant,ARRAY[]::uuid[]),false) THEN
  RAISE EXCEPTION 'global conversation parent coordinator is not held' USING ERRCODE='55000';
 END IF;
 -- Keep the caller's queue order and leave unused scopes for other workers.
 -- TRY never waits while a caller retains earlier native pins.
 FOR device_key IN SELECT d.id FROM unnest(device_keys) WITH ORDINALITY d(id,priority) ORDER BY d.priority LOOP
  IF pg_try_advisory_xact_lock(hashtextextended('milvago.global-conversation/device/'||tenant::text||'/'||device_key::text,0)) THEN
   RETURN NEXT device_key;
   claimed:=claimed+1;
   IF claimed=maximum THEN RETURN; END IF;
  END IF;
 END LOOP;
END $devices$;
REVOKE ALL ON FUNCTION public.conversation_global_locks_held(uuid,uuid[]),
 public.try_conversation_global_scope(uuid,boolean),public.try_conversation_global_devices(uuid,uuid[],integer),
 public.lock_conversation_global_retirement(uuid),public.request_conversation_global_retirement(uuid,uuid),
 public.release_conversation_global_retirement(uuid,uuid) FROM PUBLIC;
