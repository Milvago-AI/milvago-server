CREATE TABLE IF NOT EXISTS public.readmodel_conversation_global_retirement (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations(id) ON DELETE CASCADE,
 generation bigint NOT NULL CHECK(generation>0),
 stream smallint NOT NULL CHECK(stream BETWEEN 0 AND 2),
 cursor_set boolean NOT NULL,
 bucket_start timestamptz NOT NULL CHECK(isfinite(bucket_start) AND bucket_start=date_trunc('hour',bucket_start,'UTC')),
 device_id uuid NOT NULL,
 source text NOT NULL,
 tool text NOT NULL,
 provider text NOT NULL,
 initial_key text NOT NULL,
 CHECK(NOT cursor_set OR (source='browser' AND provider IN ('chatgpt.com','chat.openai.com')
 AND (initial_key LIKE 'conv:%' OR initial_key LIKE 'corr:%' OR initial_key LIKE 'event:%')))
);
ALTER TABLE public.readmodel_conversation_global_retirement ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.readmodel_conversation_global_retirement FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.readmodel_conversation_global_retirement;
CREATE POLICY tenant ON public.readmodel_conversation_global_retirement
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.readmodel_conversation_global_retirement FROM PUBLIC;

-- Seek the physical hour/key prefix, including correlation aliases whose own
-- opening lies outside the retiring day. Repeated keys across hours are harmless.
CREATE INDEX IF NOT EXISTS readmodel_conversation_starts_retirement
 ON public.readmodel_conversation_starts(organization_id,bucket_start,device_id,source,tool,provider,initial_key);
CREATE INDEX IF NOT EXISTS readmodel_conversation_correlations_retirement
 ON public.readmodel_conversation_correlations(organization_id,bucket_start,device_id,source,tool,provider,correlation_id)
 WHERE source='browser' AND provider IN ('chatgpt.com','chat.openai.com');
CREATE INDEX IF NOT EXISTS readmodel_work_conversation_day
 ON public.readmodel_work(organization_id,bucket_start,device_id)
 WHERE family='shadow' AND device_scoped AND (dirty_models&2)=2;

CREATE OR REPLACE FUNCTION public.advance_conversation_global_retirement(tenant uuid,lease uuid,maximum integer)
RETURNS TABLE(examined integer,applied integer,prepared boolean)
LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $advance$
DECLARE coordinator bigint; active_generation bigint; active_phase text; retired_day timestamptz;
 checkpoint public.readmodel_conversation_global_retirement%ROWTYPE;
 relation_name text; key_column text; key_prefix text; seek_key text; seek_clause text;
 batch jsonb; last_key jsonb; changed bigint;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global retirement organization scope mismatch';
 END IF;
 IF maximum NOT BETWEEN 1 AND 64 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global retirement enumeration bound'; END IF;
 PERFORM public.require_conversation_global_retirement_stage(tenant,lease);
 SELECT e.generation,e.phase,e.retiring_day INTO active_generation,active_phase,retired_day
 FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=tenant;
 IF active_phase IS DISTINCT FROM 'preparing' THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement epoch is not preparing'; END IF;
 IF retired_day+interval '24 hours'>clock_timestamp()-1095*interval '24 hours' THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement exceeds the admission horizon';
 END IF;
 SELECT * INTO checkpoint FROM public.readmodel_conversation_global_retirement r WHERE r.organization_id=tenant FOR UPDATE NOWAIT;
 IF NOT FOUND OR checkpoint.generation IS DISTINCT FROM active_generation THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement checkpoint does not match its epoch';
 END IF;
 examined:=0; applied:=0; prepared:=checkpoint.stream=2;
 IF prepared THEN RETURN NEXT; RETURN; END IF;
 IF checkpoint.stream=0 THEN
  relation_name:='readmodel_conversation_starts'; key_column:='initial_key'; key_prefix:=''; seek_key:=checkpoint.initial_key;
 ELSE
  relation_name:='readmodel_conversation_correlations'; key_column:='correlation_id'; key_prefix:='corr:'; seek_key:=substr(checkpoint.initial_key,6);
 END IF;
 seek_clause:='';
 IF checkpoint.cursor_set THEN
  seek_clause:=format(' AND (h.bucket_start,h.device_id,h.source,h.tool,h.provider,h.%I)>($4,$5,$6,$7,$8,$9)',key_column);
 END IF;
 -- Identifiers and the optional clause come only from the two closed branches
 -- above. Every scope/cursor value remains bound, and opaque keys stay in SQL.
 EXECUTE format($query$
 WITH candidates AS MATERIALIZED (
 SELECT h.bucket_start,h.device_id,h.source,h.tool,h.provider,%L||h.%I AS initial_key
 FROM public.%I h WHERE h.organization_id=$1 AND h.bucket_start>=$2 AND h.bucket_start<$3
 AND h.source='browser' AND h.provider IN ('chatgpt.com','chat.openai.com') %s
 ORDER BY h.bucket_start,h.device_id,h.source,h.tool,h.provider,h.%I LIMIT $10
 ), keys AS (SELECT DISTINCT device_id,source,tool,provider,initial_key FROM candidates)
 SELECT (SELECT count(*)::integer FROM candidates),
 (SELECT jsonb_agg(to_jsonb(k) ORDER BY k.device_id,k.source,k.tool,k.provider,k.initial_key) FROM keys k),
 (SELECT to_jsonb(c) FROM candidates c ORDER BY c.bucket_start DESC,c.device_id DESC,c.source DESC,c.tool DESC,c.provider DESC,c.initial_key DESC LIMIT 1)
 $query$,key_prefix,key_column,relation_name,seek_clause,key_column)
 INTO examined,batch,last_key
 USING tenant,retired_day,retired_day+interval '24 hours',checkpoint.bucket_start,checkpoint.device_id,checkpoint.source,checkpoint.tool,checkpoint.provider,seek_key,maximum;
 IF examined=0 THEN
  UPDATE public.readmodel_conversation_global_retirement r SET stream=r.stream+1,cursor_set=false,bucket_start=retired_day,
  device_id='00000000-0000-0000-0000-000000000000',source='',tool='',provider='',initial_key=''
  WHERE r.organization_id=tenant AND r.generation=active_generation;
  GET DIAGNOSTICS changed=ROW_COUNT;
  prepared:=checkpoint.stream=1;
 ELSE
  applied:=public.stage_conversation_global_retirement_keys(tenant,lease,batch);
  UPDATE public.readmodel_conversation_global_retirement r SET cursor_set=true,bucket_start=(last_key->>'bucket_start')::timestamptz,
  device_id=(last_key->>'device_id')::uuid,source=last_key->>'source',tool=last_key->>'tool',provider=last_key->>'provider',initial_key=last_key->>'initial_key'
  WHERE r.organization_id=tenant AND r.generation=active_generation;
  GET DIAGNOSTICS changed=ROW_COUNT;
 END IF;
 IF changed<>1 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement lost its checkpoint'; END IF;
 RETURN NEXT;
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION USING ERRCODE=SQLSTATE,MESSAGE='private global conversation retirement enumeration failed';
END $advance$;
REVOKE ALL ON FUNCTION public.advance_conversation_global_retirement(uuid,uuid,integer) FROM PUBLIC;

-- The caller performs physical DROP and invokes this in the SAME transaction.
-- On any error it must roll back that entire transaction, including the DDL.
CREATE OR REPLACE FUNCTION public.commit_conversation_global_retirement(tenant uuid,lease uuid)
RETURNS void LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $commit$
DECLARE coordinator bigint; active_generation bigint; active_phase text; retired_day timestamptz;
 floor_at timestamptz; changed bigint;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global retirement organization scope mismatch';
 END IF;
 coordinator:=hashtextextended('milvago.global-conversation/org/'||tenant::text,0);
 IF NOT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND pid=pg_backend_pid() AND granted AND objsubid=1 AND mode='ExclusiveLock'
 AND classid=((coordinator>>32)&4294967295)::oid AND objid=(coordinator&4294967295)::oid
 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='exclusive global retirement coordinator missing';
 END IF;
 IF (SELECT count(DISTINCT relation) FROM pg_locks WHERE locktype='relation' AND pid=pg_backend_pid() AND granted AND mode='AccessExclusiveLock'
 AND relation IN ('public.shadow_events'::regclass,'public.shadow_content'::regclass))<>2 THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement source roots are not fenced';
 END IF;
 PERFORM 1 FROM public.conversation_global_retirement_intent i WHERE i.organization_id=tenant AND i.lease_token=lease AND i.lease_until>clock_timestamp() FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='active global retirement lease missing'; END IF;
 SELECT e.generation,e.phase,e.retiring_day INTO active_generation,active_phase,retired_day
 FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=tenant FOR UPDATE;
 IF active_phase IS DISTINCT FROM 'preparing' THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement epoch is not preparing'; END IF;
 IF retired_day+interval '24 hours'>clock_timestamp()-1095*interval '24 hours' THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement exceeds the admission horizon';
 END IF;
 PERFORM 1 FROM public.readmodel_conversation_global_retirement r WHERE r.organization_id=tenant AND r.generation=active_generation AND r.stream=2 FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement enumeration is incomplete'; END IF;
 IF to_regclass(format('milvago_storage.shadow_events_d%s',to_char(retired_day AT TIME ZONE 'UTC','YYYYMMDD'))) IS NOT NULL
 OR to_regclass(format('milvago_storage.shadow_content_d%s',to_char(retired_day AT TIME ZONE 'UTC','YYYYMMDD'))) IS NOT NULL THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement physical source still exists';
 END IF;
 IF EXISTS(SELECT 1 FROM public.readmodel_work WHERE organization_id=tenant AND family='shadow' AND device_scoped AND (dirty_models&2)=2
 AND bucket_start>=retired_day AND bucket_start<retired_day+interval '24 hours') THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement source publication is incomplete';
 END IF;
 SELECT b.covered_from INTO floor_at FROM public.conversation_global_source_bounds(tenant) b;
 UPDATE public.readmodel_conversation_global_coverage c SET covered_from=greatest(c.covered_from,floor_at)
 WHERE c.organization_id=tenant AND c.enumeration='device_hours_v3';
 GET DIAGNOSTICS changed=ROW_COUNT;
 IF changed<>1 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement coverage disappeared'; END IF;
 UPDATE public.readmodel_conversation_global_bootstrap b SET covered_from=greatest(b.covered_from,floor_at) WHERE b.organization_id=tenant;
 GET DIAGNOSTICS changed=ROW_COUNT;
 IF changed<>1 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement bootstrap disappeared'; END IF;
 UPDATE public.readmodel_conversation_global_epoch e SET phase='committed',updated_at=clock_timestamp()
 WHERE e.organization_id=tenant AND e.generation=active_generation AND e.phase='preparing';
 GET DIAGNOSTICS changed=ROW_COUNT;
 IF changed<>1 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement lost its epoch'; END IF;
 INSERT INTO public.audit(organization_id,actor,action,target,details)
 VALUES(tenant,'system','retention.partition.drop','shadow_events',jsonb_build_object('from',retired_day,'to',retired_day+interval '24 hours','partitions',2));
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION USING ERRCODE=SQLSTATE,MESSAGE='private global conversation retirement commit failed';
END $commit$;
REVOKE ALL ON FUNCTION public.commit_conversation_global_retirement(uuid,uuid) FROM PUBLIC;
