-- Extend only known checkpoint contracts, and preserve them on reinitialization.
DO $coverage$
DECLARE definition text;
BEGIN
 SELECT pg_get_constraintdef(c.oid) INTO definition FROM pg_constraint c
 WHERE c.conrelid='public.readmodel_backfills'::regclass AND c.conname='readmodel_backfills_model_check' AND c.contype='c';
 IF definition='CHECK ((model = ANY (ARRAY[''presence_v1''::text, ''presence_v2''::text, ''conversation_corr_v1''::text])))' THEN
  ALTER TABLE public.readmodel_backfills DROP CONSTRAINT readmodel_backfills_model_check;
  ALTER TABLE public.readmodel_backfills ADD CONSTRAINT readmodel_backfills_model_check CHECK(model IN ('presence_v1','presence_v2','conversation_corr_v1','conversation_global_v3'));
 ELSIF definition IS DISTINCT FROM 'CHECK ((model = ANY (ARRAY[''presence_v1''::text, ''presence_v2''::text, ''conversation_corr_v1''::text, ''conversation_global_v3''::text])))' THEN
  RAISE EXCEPTION 'incompatible global coverage version constraint';
 END IF;
 SELECT pg_get_constraintdef(c.oid) INTO definition FROM pg_constraint c
 WHERE c.conrelid='public.readmodel_backfills'::regclass AND c.conname='readmodel_backfills_enumeration_check' AND c.contype='c';
 IF definition='CHECK ((enumeration = ANY (ARRAY[''events_v1''::text, ''device_hours_v1''::text, ''device_hours_v2''::text])))' THEN
  ALTER TABLE public.readmodel_backfills DROP CONSTRAINT readmodel_backfills_enumeration_check;
  ALTER TABLE public.readmodel_backfills ADD CONSTRAINT readmodel_backfills_enumeration_check CHECK(enumeration IN ('events_v1','device_hours_v1','device_hours_v2','device_hours_v3'));
 ELSIF definition IS DISTINCT FROM 'CHECK ((enumeration = ANY (ARRAY[''events_v1''::text, ''device_hours_v1''::text, ''device_hours_v2''::text, ''device_hours_v3''::text])))' AND definition IS DISTINCT FROM 'CHECK ((enumeration = ANY (ARRAY[''events_v1''::text, ''device_hours_v1''::text, ''device_hours_v2''::text, ''device_hours_v3''::text, ''device_hours_routes_v1''::text])))' THEN
  RAISE EXCEPTION 'incompatible global cursor enumeration constraint';
 END IF;
END $coverage$;

-- Catalog bounds include physically surviving grace days. A moving admission
-- floor alone cannot certify that such retained source was enumerated.
CREATE OR REPLACE FUNCTION public.conversation_global_source_floor(tenant uuid)
RETURNS timestamptz LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $floor$
DECLARE earliest timestamptz; overflow_first timestamptz; valid boolean; children bigint;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global source calendar scope mismatch';
 END IF;
 IF pg_get_partkeydef('public.shadow_events'::regclass) IS DISTINCT FROM 'RANGE (occurred_at)' THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global source calendar is not temporal';
 END IF;
 WITH bounds AS MATERIALIZED (
 SELECT c.oid,c.relkind,c.relowner,c.relrowsecurity,c.relforcerowsecurity,pg_get_expr(c.relpartbound,c.oid) AS definition,
 regexp_match(pg_get_expr(c.relpartbound,c.oid),'^FOR VALUES FROM \(''([^'']+)''\) TO \(''([^'']+)''\)$') AS edge
 FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid WHERE i.inhparent='public.shadow_events'::regclass
 ), dates AS (
 SELECT *, (edge[1])::timestamptz AS lower_bound,(edge[2])::timestamptz AS upper_bound FROM bounds
 ) SELECT min(lower_bound),bool_and((relkind='r' AND relowner=current_user::regrole AND
 CASE WHEN definition='DEFAULT' THEN oid=to_regclass('milvago_storage.shadow_events_overflow') AND relrowsecurity AND relforcerowsecurity
 AND EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=dates.oid AND t.tgname='reject_unprepared_partition' AND NOT t.tgisinternal
 AND t.tgenabled IN ('O','A') AND t.tgfoid='public.reject_unprepared_partition()'::regprocedure)
 ELSE edge IS NOT NULL AND isfinite(lower_bound) AND isfinite(upper_bound)
 AND lower_bound=date_trunc('day',lower_bound,'UTC') AND upper_bound=lower_bound+interval '24 hours' END) IS TRUE),count(*)
 INTO earliest,valid,children FROM dates;
 IF valid IS NOT TRUE OR earliest IS NULL OR children NOT BETWEEN 1 AND 10000 THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global source calendar has incompatible bounds';
 END IF;
 -- A bound parent query prunes every dated leaf at/above its earliest lower
 -- bound. Parent RLS still applies; direct private-leaf reads would not be valid.
 EXECUTE 'SELECT min(e.occurred_at) FROM public.shadow_events e WHERE e.organization_id=$1 AND e.occurred_at<$2'
 INTO overflow_first USING tenant,earliest;
 IF overflow_first IS NOT NULL THEN earliest:=least(earliest,date_trunc('day',overflow_first,'UTC')); END IF;
 RETURN earliest;
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION USING ERRCODE=SQLSTATE,MESSAGE='private global conversation source calendar failed';
END $floor$;
REVOKE ALL ON FUNCTION public.conversation_global_source_floor(uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.conversation_global_source_bounds(tenant uuid)
RETURNS TABLE(covered_from timestamptz,covered_to timestamptz)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE ROWS 1
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $bounds$
DECLARE overflow_last timestamptz;
BEGIN
 covered_from:=public.conversation_global_source_floor(tenant);
 SELECT max((edge[2])::timestamptz) INTO covered_to FROM (
 SELECT regexp_match(pg_get_expr(c.relpartbound,c.oid),'^FOR VALUES FROM \(''([^'']+)''\) TO \(''([^'']+)''\)$') AS edge
 FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid WHERE i.inhparent='public.shadow_events'::regclass) bounds;
 EXECUTE 'SELECT max(e.occurred_at) FROM public.shadow_events e WHERE e.organization_id=$1 AND e.occurred_at>=$2'
 INTO overflow_last USING tenant,covered_to;
 IF overflow_last IS NOT NULL THEN covered_to:=greatest(covered_to,date_trunc('day',overflow_last,'UTC')+interval '24 hours'); END IF;
 IF covered_from IS NULL OR covered_to IS NULL OR NOT isfinite(covered_from) OR NOT isfinite(covered_to) OR covered_from>=covered_to THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global source calendar has incompatible limits';
 END IF;
 IF covered_to-covered_from>4096*interval '24 hours' THEN
  RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='global source calendar exceeds supported enumeration span';
 END IF;
 RETURN NEXT;
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION USING ERRCODE=SQLSTATE,MESSAGE='private global conversation source bounds failed';
END $bounds$;
REVOKE ALL ON FUNCTION public.conversation_global_source_bounds(uuid) FROM PUBLIC;
