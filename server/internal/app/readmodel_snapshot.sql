-- The persistent header is also the native publication/invalidation fence.
-- Never lazily insert or delete it: a missing row would let an eraser miss a
-- concurrent publisher and allow old aggregates to reappear after erasure.
CREATE TABLE IF NOT EXISTS public.readmodel_presence_snapshots (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations ON DELETE CASCADE,
 retention_days integer CHECK(retention_days BETWEEN 1 AND 1095),
 identity_days integer CHECK(identity_days BETWEEN 7 AND 1095),
 window_days integer CHECK(window_days BETWEEN 1 AND 31),
 as_of timestamptz NOT NULL DEFAULT '-infinity',
 valid_until timestamptz NOT NULL DEFAULT '-infinity',
 fact_valid_until timestamptz NOT NULL DEFAULT '-infinity',
 source_snapshot pg_snapshot,
 payload jsonb NOT NULL DEFAULT '[]' CHECK(jsonb_typeof(payload)='array' AND jsonb_array_length(payload)<=256 AND octet_length(payload::text)<=131072),
 expirations jsonb NOT NULL DEFAULT '{}' CHECK(jsonb_typeof(expirations)='object' AND octet_length(expirations::text)<=4194304)
);
ALTER TABLE public.readmodel_presence_snapshots ADD COLUMN IF NOT EXISTS expirations jsonb NOT NULL DEFAULT '{}'
 CHECK(jsonb_typeof(expirations)='object' AND octet_length(expirations::text)<=4194304);
ALTER TABLE public.readmodel_presence_snapshots ADD COLUMN IF NOT EXISTS row_store boolean NOT NULL DEFAULT false;
ALTER TABLE public.readmodel_presence_snapshots ADD COLUMN IF NOT EXISTS published_once boolean NOT NULL DEFAULT false;
ALTER TABLE public.readmodel_presence_snapshots ADD COLUMN IF NOT EXISTS identity_cutoff timestamptz NOT NULL DEFAULT '-infinity';
-- Large catalogues use one private row per provider instead of a truncated blob.
-- The persistent header remains the single publication/erasure fence.
CREATE TABLE IF NOT EXISTS public.readmodel_presence_snapshot_rows (
 organization_id uuid NOT NULL REFERENCES public.readmodel_presence_snapshots ON DELETE CASCADE,
 provider text NOT NULL,
 visits bigint NOT NULL CHECK(visits>=0), blocked bigint NOT NULL CHECK(blocked>=0),
 devices bigint NOT NULL CHECK(devices>=0), accounts bigint NOT NULL CHECK(accounts>=0),
 last_seen timestamptz NOT NULL, first_seen timestamptz NOT NULL,
 expiration_schedule jsonb NOT NULL CHECK(jsonb_typeof(expiration_schedule)='array' AND octet_length(expiration_schedule::text)<=4194304),
 PRIMARY KEY(organization_id,provider)
);
ALTER TABLE public.readmodel_presence_snapshot_rows ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.readmodel_presence_snapshot_rows FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.readmodel_presence_snapshot_rows;
CREATE POLICY tenant ON public.readmodel_presence_snapshot_rows
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.readmodel_presence_snapshot_rows FROM PUBLIC;
ALTER TABLE public.readmodel_presence_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.readmodel_presence_snapshots FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.readmodel_presence_snapshots;
CREATE POLICY tenant ON public.readmodel_presence_snapshots
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.readmodel_presence_snapshots FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.seed_presence_snapshot() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $seed$
DECLARE previous_scope text:=current_setting('milvago.organization_id',true);
BEGIN
 PERFORM set_config('milvago.organization_id',NEW.id::text,true);
 INSERT INTO public.readmodel_presence_snapshots(organization_id) VALUES(NEW.id);
 PERFORM set_config('milvago.organization_id',coalesce(previous_scope,''),true);
 RETURN NEW;
END $seed$;

CREATE OR REPLACE FUNCTION public.invalidate_presence_snapshot(tenant uuid) RETURNS void
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path=pg_catalog AS $invalidate$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 PERFORM public.bump_presence_history(tenant);
 -- Take the lock even on an already-invalid header. A publisher could hold
 -- that version while preparing its first valid result.
 PERFORM 1 FROM public.readmodel_presence_snapshots s WHERE s.organization_id=tenant FOR UPDATE;
 IF NOT FOUND THEN RETURN; END IF;
 UPDATE public.readmodel_presence_snapshots s SET valid_until='-infinity',payload='[]',source_snapshot=NULL,expirations='{}',row_store=false
 WHERE s.organization_id=tenant AND (s.valid_until<>'-infinity'::timestamptz OR s.payload<>'[]'::jsonb OR s.source_snapshot IS NOT NULL OR s.expirations<>'{}'::jsonb OR s.row_store);
 IF FOUND THEN DELETE FROM public.readmodel_presence_snapshot_rows r WHERE r.organization_id=tenant; END IF;
END $invalidate$;

CREATE OR REPLACE FUNCTION public.invalidate_presence_snapshot_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $change$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (OLD.user_key,OLD.provider,OLD.action,OLD.detector) IS NOT DISTINCT FROM
     (NEW.user_key,NEW.provider,NEW.action,NEW.detector) THEN RETURN NEW; END IF;
 END IF;
 PERFORM public.invalidate_presence_snapshot(OLD.organization_id);
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $change$;

-- Anonymous four-second expiry schedules preserve exact distinct counts without
-- retaining account keys or ending the cache at each individual expiration.
CREATE OR REPLACE FUNCTION public.rebuild_presence_platform_snapshot(tenant uuid,requested_identity_days integer) RETURNS boolean
-- This analytic allowance belongs only to the restricted background publisher.
-- API fallback keeps its own memory setting; SQL and temporary-file caps remain.
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=force_custom_plan SET work_mem='32MB' AS $publish$
DECLARE data_days integer; width_days integer; anchor timestamptz:=statement_timestamp();
 expiry timestamptz; fact_expiry timestamptz; providers integer; summary jsonb; source_view pg_snapshot;
 schedule jsonb; schedule_points integer; use_rows boolean;
 previous_identity text:=current_setting('milvago.identity_retained_after',true);
 effective_cutoff timestamptz;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF requested_identity_days NOT BETWEEN 7 AND 1095 THEN
  RAISE EXCEPTION 'invalid platform snapshot identity policy' USING ERRCODE='22023';
 END IF;
 effective_cutoff:=public.effective_identity_read_cutoff(tenant,anchor-requested_identity_days*interval '24 hours');
 SELECT p.days INTO STRICT data_days FROM public.readmodel_lock_parents(tenant) p(days);
 width_days:=least(31,data_days);
 -- Initial coverage can leave a large raw-history reconstruction to the durable
 -- publisher. After the instance has served a complete snapshot, live backlog
 -- must not freeze new publications, including after a policy change or erasure.
 -- This progress flag only permits reconstruction: no previous payload is reused,
 -- and the current policy, source visibility and erasure fence still apply.
 -- Keep both checks in one statement snapshot. CASE skips the initial
 -- queue scan on subsequent refreshes, even if the drained heap is large.
 IF (CASE WHEN EXISTS(SELECT 1 FROM public.readmodel_presence_snapshots s WHERE s.organization_id=tenant
   AND isfinite(s.as_of) AND s.published_once) THEN false
  ELSE (SELECT count(*) FROM (SELECT 1 FROM public.readmodel_work w
   WHERE w.organization_id=tenant AND w.family='shadow' LIMIT 5001) pending)>5000
 END) THEN RETURN false; END IF;
 -- Source FK locks precede the root header, as they do in device erasure.
 BEGIN
  PERFORM public.rebuild_presence_history(tenant,data_days,requested_identity_days);
 EXCEPTION WHEN foreign_key_violation THEN
  -- A source key can disappear after the build's frozen read. Discard only
  -- that staging attempt; the next statement reads the exact current source.
  NULL;
 END;
 PERFORM 1 FROM public.readmodel_presence_snapshots s WHERE s.organization_id=tenant FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'platform snapshot header is not initialized'; END IF;
 -- Allow a slow publication to overlap the next rebuild. A coordinator
 -- tick can cost another second. The hard lifetime stays at four seconds.
 IF EXISTS(SELECT 1 FROM public.readmodel_presence_snapshots s WHERE s.organization_id=tenant
  AND s.retention_days=data_days AND s.identity_days=requested_identity_days AND s.window_days=width_days
  AND greatest(s.identity_cutoff,anchor-requested_identity_days*interval '24 hours')>=effective_cutoff
  AND s.as_of>anchor-interval '2 seconds' AND s.valid_until>clock_timestamp()+interval '2500 milliseconds') THEN RETURN false; END IF;
 PERFORM set_config('milvago.identity_retained_after',effective_cutoff::text,true);
 DELETE FROM public.readmodel_presence_snapshot_rows r WHERE r.organization_id=tenant;
 WITH state AS MATERIALIZED (
  SELECT * FROM public.read_presence_platform_state(tenant,anchor-width_days*interval '24 hours',anchor,requested_identity_days,0,ARRAY[]::text[]) LIMIT 257
 ) SELECT count(*)::integer,
  coalesce(jsonb_agg(jsonb_build_object('provider',s.provider,'visits',s.visits,'blocked',s.blocked,'devices',s.devices,'accounts',s.accounts,'last_seen',s.last_seen,'first_seen',s.first_seen) ORDER BY s.last_seen DESC,s.provider),'[]'::jsonb),
  coalesce(min(s.first_seen)+width_days*interval '24 hours','infinity'::timestamptz),pg_current_snapshot(),
  coalesce(jsonb_object_agg(s.provider,s.expiration_schedule),'{}'::jsonb),coalesce(sum(jsonb_array_length(s.expiration_schedule)),0)::integer
  INTO providers,summary,fact_expiry,source_view,schedule,schedule_points FROM state s;
 expiry:=anchor+interval '4 seconds';
 use_rows:=providers>256 OR octet_length(summary::text)>131072 OR schedule_points>65536 OR octet_length(schedule::text)>4194304;
 IF use_rows THEN
  -- The complete second read replaces the tentative inline result. Capture
  -- its own source snapshot in that same statement; never mix two visibilities.
  WITH state AS MATERIALIZED (
   SELECT * FROM public.read_presence_platform_state(tenant,anchor-width_days*interval '24 hours',anchor,requested_identity_days,0,ARRAY[]::text[])
  ), frozen AS MATERIALIZED (SELECT pg_current_snapshot() snapshot), stored AS (
   INSERT INTO public.readmodel_presence_snapshot_rows(organization_id,provider,visits,blocked,devices,accounts,last_seen,first_seen,expiration_schedule)
   SELECT tenant,s.provider,s.visits,s.blocked,s.devices,s.accounts,s.last_seen,s.first_seen,s.expiration_schedule
   FROM state s CROSS JOIN frozen RETURNING first_seen
  ) SELECT coalesce(min(s.first_seen)+width_days*interval '24 hours','infinity'::timestamptz),(SELECT snapshot FROM frozen)
  INTO fact_expiry,source_view FROM stored s;
  summary:='[]'; schedule:='{}';
 END IF;
 PERFORM set_config('milvago.identity_retained_after',coalesce(previous_identity,''),true);
 IF expiry<=clock_timestamp() THEN
  expiry:='-infinity'; summary:='[]'; schedule:='{}'; use_rows:=false;
  DELETE FROM public.readmodel_presence_snapshot_rows r WHERE r.organization_id=tenant;
 END IF;
 -- Record an explicit writing XID at or after the saved snapshot horizon,
 -- independently of the publisher's older transaction ID. PostgreSQL also
 -- journals commits of assigned read-only XIDs; those are not WAL-free holes.
 -- Keep this exception block for the independently checked publication fence.
 BEGIN
  UPDATE public.readmodel_presence_snapshots s SET retention_days=data_days,identity_days=requested_identity_days,
   window_days=width_days,as_of=anchor,valid_until=expiry,fact_valid_until=fact_expiry,payload=summary,source_snapshot=source_view,expirations=schedule,row_store=use_rows,identity_cutoff=effective_cutoff,
   published_once=s.published_once OR expiry>'-infinity'::timestamptz
   WHERE s.organization_id=tenant;
 EXCEPTION WHEN OTHERS THEN RAISE;
 END;
 RETURN expiry>clock_timestamp();
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION 'private platform snapshot publication failed' USING ERRCODE=SQLSTATE;
END $publish$;

CREATE OR REPLACE FUNCTION public.purge_presence_snapshot(tenant uuid) RETURNS integer
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path=pg_catalog AS $purge$
DECLARE changed integer;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 PERFORM 1 FROM public.readmodel_lock_parents(tenant);
 IF NOT FOUND THEN RETURN 0; END IF;
 PERFORM 1 FROM public.readmodel_presence_snapshots s WHERE s.organization_id=tenant FOR UPDATE SKIP LOCKED;
 IF NOT FOUND THEN RETURN 0; END IF;
 UPDATE public.readmodel_presence_snapshots s SET payload='[]',source_snapshot=NULL,valid_until='-infinity',expirations='{}',row_store=false
 WHERE s.organization_id=tenant AND (s.payload<>'[]'::jsonb OR s.source_snapshot IS NOT NULL OR s.expirations<>'{}'::jsonb OR s.row_store)
 AND (s.valid_until<=clock_timestamp() OR s.as_of<=clock_timestamp()-interval '4 seconds');
 GET DIAGNOSTICS changed=ROW_COUNT;
 IF changed>0 THEN DELETE FROM public.readmodel_presence_snapshot_rows r WHERE r.organization_id=tenant; END IF;
 RETURN changed;
END $purge$;

CREATE OR REPLACE FUNCTION public.presence_snapshot_expiry(tenant uuid,expired_from timestamptz,expired_to timestamptz,source_view pg_snapshot)
RETURNS TABLE(provider text,visits bigint,blocked bigint)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog SET plan_cache_mode=force_custom_plan AS $expiry$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN RETURN; END IF;
 IF expired_to<expired_from OR expired_to-expired_from>interval '4 seconds' THEN
  RAISE EXCEPTION 'invalid snapshot expiry slice' USING ERRCODE='22023';
 END IF;
 -- Typed scalar bounds prune daily leaves before relation locks are taken.
 -- OFFSET keeps each private receipt lookup behind the small source slice.
 RETURN QUERY EXECUTE 'SELECT e.provider,count(*)::bigint,count(*) FILTER(WHERE e.action=''blocked'')::bigint
  FROM public.shadow_events e CROSS JOIN LATERAL (
   SELECT r.admitted_xid FROM public.event_registry r WHERE r.organization_id=$1 AND r.device_id=e.device_id AND r.event_id=e.id OFFSET 0
  ) receipt
  WHERE e.organization_id=$1 AND e.detector=''presence'' AND e.occurred_at>=$2 AND e.occurred_at<$3
   AND pg_visible_in_snapshot(receipt.admitted_xid,$4)
  GROUP BY e.provider' USING tenant,expired_from,expired_to,source_view;
END $expiry$;

-- Replacing an expired minimum must use the publication's original visibility.
-- A fact committed afterwards cannot become the first fact in an older count.
CREATE OR REPLACE FUNCTION public.presence_snapshot_first(tenant uuid,host text,lower_bound timestamptz,upper_bound timestamptz,source_view pg_snapshot)
RETURNS timestamptz
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog SET plan_cache_mode=force_custom_plan AS $first$
DECLARE first_at timestamptz;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN RETURN NULL; END IF;
 IF upper_bound<lower_bound OR upper_bound-lower_bound>interval '31 days' THEN
  RAISE EXCEPTION 'invalid snapshot first-fact window' USING ERRCODE='22023';
 END IF;
 EXECUTE 'SELECT e.occurred_at FROM public.shadow_events e CROSS JOIN LATERAL (
  SELECT r.admitted_xid FROM public.event_registry r WHERE r.organization_id=$1 AND r.device_id=e.device_id AND r.event_id=e.id OFFSET 0
 ) receipt
 WHERE e.organization_id=$1 AND e.detector=''presence'' AND e.provider=$2 AND e.occurred_at>=$3 AND e.occurred_at<$4
 AND pg_visible_in_snapshot(receipt.admitted_xid,$5) ORDER BY e.occurred_at LIMIT 1'
 INTO first_at USING tenant,host,lower_bound,upper_bound,source_view;
 RETURN first_at;
END $first$;

-- Evaluate in the same stable statement as the rows: no separate readiness
-- transaction can race an erasure and turn an unavailable result into emptiness.
CREATE OR REPLACE FUNCTION public.current_presence_ready(tenant uuid,requested_identity_days integer,with_first boolean)
RETURNS boolean
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog AS $ready$
DECLARE data_days integer; anchor timestamptz:=statement_timestamp();
 effective_cutoff timestamptz:=coalesce(nullif(current_setting('milvago.identity_retained_after',true),''),'infinity')::timestamptz;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN RETURN false; END IF;
 IF requested_identity_days NOT BETWEEN 7 AND 1095 THEN
  RAISE EXCEPTION 'invalid current platform scope' USING ERRCODE='22023';
 END IF;
 SELECT s.retention_days INTO STRICT data_days FROM public.settings s WHERE s.organization_id=tenant;
 effective_cutoff:=public.effective_identity_read_cutoff(tenant,effective_cutoff);
 IF EXISTS(
  SELECT 1 FROM public.readmodel_presence_snapshots h WHERE h.organization_id=tenant
  AND (effective_cutoff='infinity'::timestamptz OR greatest(h.identity_cutoff,anchor-requested_identity_days*interval '24 hours')>=effective_cutoff)
  AND h.retention_days=data_days AND h.identity_days=requested_identity_days AND h.window_days=least(31,data_days)
  AND h.as_of<=anchor AND h.as_of>anchor-interval '4 seconds' AND h.valid_until>anchor AND h.source_snapshot IS NOT NULL
  AND (NOT with_first OR h.row_store OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(h.payload) x WHERE NOT x ? 'first_seen'))
 ) THEN RETURN true; END IF;
 -- A bounded small-tenant fallback preserves immediate setup and existing
 -- behavior. Large migrations must wait for their restricted publisher.
 RETURN (SELECT count(*) FROM (SELECT 1 FROM public.devices d WHERE d.organization_id=tenant LIMIT 1001) sample)<=1000;
END $ready$;

-- Current inventory explicitly permits bounded freshness. Historical readers
-- keep their exact six-argument function and never use this snapshot path.
CREATE OR REPLACE FUNCTION public.read_current_presence_platform_rows(tenant uuid,requested_identity_days integer,min_devices integer,excluded text[],with_first boolean)
RETURNS TABLE(provider text,visits bigint,blocked bigint,devices bigint,accounts bigint,last_seen timestamptz,first_seen timestamptz)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=force_custom_plan AS $current$
DECLARE data_days integer; width_days integer; anchor timestamptz:=statement_timestamp();
 effective_cutoff timestamptz:=coalesce(nullif(current_setting('milvago.identity_retained_after',true),''),'infinity')::timestamptz;
 header public.readmodel_presence_snapshots%ROWTYPE; expired jsonb:='{}';
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN RETURN; END IF;
 IF requested_identity_days NOT BETWEEN 7 AND 1095 OR min_devices NOT BETWEEN 0 AND 100 THEN
  RAISE EXCEPTION 'invalid current platform scope' USING ERRCODE='22023';
 END IF;
 effective_cutoff:=public.effective_identity_read_cutoff(tenant,effective_cutoff);
 SELECT s.retention_days INTO STRICT data_days FROM public.settings s WHERE s.organization_id=tenant;
 width_days:=least(31,data_days);
 SELECT h.* INTO header FROM public.readmodel_presence_snapshots h WHERE h.organization_id=tenant
  AND h.retention_days=data_days AND h.identity_days=requested_identity_days AND h.window_days=width_days
  AND h.as_of<=anchor AND h.as_of>anchor-interval '4 seconds' AND h.valid_until>anchor AND h.source_snapshot IS NOT NULL
  AND (NOT with_first OR h.row_store OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(h.payload) x WHERE NOT x ? 'first_seen'));
 IF FOUND AND (effective_cutoff='infinity'::timestamptz OR greatest(header.identity_cutoff,anchor-requested_identity_days*interval '24 hours')>=effective_cutoff) THEN
  IF anchor>=header.fact_valid_until THEN
   SELECT coalesce(jsonb_object_agg(e.provider,jsonb_build_object('visits',e.visits,'blocked',e.blocked)),'{}') INTO expired
   FROM public.presence_snapshot_expiry(tenant,header.as_of-width_days*interval '24 hours',anchor-width_days*interval '24 hours',header.source_snapshot) e;
  END IF;
  RETURN QUERY SELECT s.provider,s.visits-coalesce((expired->s.provider->>'visits')::bigint,0),
   s.blocked-coalesce((expired->s.provider->>'blocked')::bigint,0),s.devices-due.devices,
   CASE WHEN effective_cutoff='infinity'::timestamptz THEN 0::bigint ELSE s.accounts-due.accounts END,s.last_seen,
   CASE WHEN NOT with_first THEN NULL::timestamptz
    WHEN s.first_seen>=anchor-width_days*interval '24 hours' THEN s.first_seen
    ELSE public.presence_snapshot_first(tenant,s.provider,anchor-width_days*interval '24 hours',header.as_of,header.source_snapshot) END
  FROM (
   SELECT p.*,coalesce(header.expirations->p.provider,'[]'::jsonb) expiration_schedule
   FROM jsonb_to_recordset(header.payload)
    AS p(provider text,visits bigint,blocked bigint,devices bigint,accounts bigint,last_seen timestamptz,first_seen timestamptz)
   WHERE NOT header.row_store
   UNION ALL
   SELECT r.provider,r.visits,r.blocked,r.devices,r.accounts,r.last_seen,r.first_seen,r.expiration_schedule
   FROM public.readmodel_presence_snapshot_rows r WHERE r.organization_id=tenant AND header.row_store
  ) s
  CROSS JOIN LATERAL (
   SELECT coalesce(sum((e.value->>1)::bigint),0)::bigint devices,coalesce(sum((e.value->>2)::bigint),0)::bigint accounts
   FROM jsonb_array_elements(s.expiration_schedule) e(value)
   WHERE (e.value->>0)::timestamptz<anchor
  ) due
  WHERE s.provider<>ALL(excluded) AND s.devices-due.devices>=min_devices AND s.devices-due.devices>0
   AND s.visits-coalesce((expired->s.provider->>'visits')::bigint,0)>0
  ORDER BY s.last_seen DESC,s.provider LIMIT CASE WHEN with_first THEN NULL ELSE 256 END;
  RETURN;
 END IF;
 IF NOT public.current_presence_ready(tenant,requested_identity_days,with_first) THEN RETURN; END IF;
 RETURN QUERY SELECT s.provider,s.visits,s.blocked,s.devices,s.accounts,s.last_seen,s.first_seen
 FROM public.read_presence_platform_state(tenant,anchor-width_days*interval '24 hours',anchor,requested_identity_days,min_devices,excluded) s
 ORDER BY s.last_seen DESC,s.provider LIMIT CASE WHEN with_first THEN NULL ELSE 256 END;
END $current$;

CREATE OR REPLACE FUNCTION public.read_current_presence_platforms(tenant uuid,requested_identity_days integer,min_devices integer,excluded text[])
RETURNS TABLE(provider text,visits bigint,blocked bigint,devices bigint,accounts bigint,last_seen timestamptz)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog AS $public$
 SELECT s.provider,s.visits,s.blocked,s.devices,s.accounts,s.last_seen
 FROM public.read_current_presence_platform_rows(tenant,requested_identity_days,min_devices,excluded,false) s
$public$;

CREATE OR REPLACE FUNCTION public.read_current_presence_inventory(tenant uuid,requested_identity_days integer,min_devices integer,excluded text[])
RETURNS TABLE(provider text,visits bigint,blocked bigint,devices bigint,accounts bigint,last_seen timestamptz,first_seen timestamptz)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog AS $public$
 SELECT * FROM public.read_current_presence_platform_rows(tenant,requested_identity_days,min_devices,excluded,true)
$public$;

REVOKE ALL ON FUNCTION public.seed_presence_snapshot(),public.invalidate_presence_snapshot(uuid),
 public.invalidate_presence_snapshot_change(),public.rebuild_presence_platform_snapshot(uuid,integer),public.purge_presence_snapshot(uuid),
 public.read_current_presence_platforms(uuid,integer,integer,text[]),public.read_current_presence_inventory(uuid,integer,integer,text[]),
 public.current_presence_ready(uuid,integer,boolean),
 public.read_current_presence_platform_rows(uuid,integer,integer,text[],boolean),
 public.presence_snapshot_first(uuid,text,timestamptz,timestamptz,pg_snapshot),
 public.presence_snapshot_expiry(uuid,timestamptz,timestamptz,pg_snapshot) FROM PUBLIC;
