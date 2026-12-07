-- Cache the INSERT body while planning temporal FK checks with their actual keys.
-- The materialized dependency switches mode before the first INSERT can run.
-- Function SET scope restores the caller's mode, including on exceptions.
CREATE OR REPLACE FUNCTION public.ingest_pipeline_fact(uuid,uuid,uuid,timestamp with time zone,text,text,text,text,text,text,text,text,text,text,integer,jsonb,bigint,timestamp with time zone,text,text,text,jsonb,text,text,text,bigint,bigint,bigint,bigint,boolean,bytea,integer,text,text,text,text,jsonb,integer,timestamp with time zone) RETURNS void
LANGUAGE plpgsql VOLATILE PARALLEL UNSAFE SECURITY INVOKER
SET search_path=pg_catalog SET plan_cache_mode=force_generic_plan
AS $pipeline$
DECLARE inserted_organization uuid; inserted_device uuid; inserted_event uuid;
BEGIN
 IF $1 IS DISTINCT FROM nullif(pg_catalog.current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'ingestion organization context mismatch' USING ERRCODE='42501';
 END IF;
 IF $2 IS NULL OR $3 IS NULL OR $4 IS NULL THEN
  RAISE EXCEPTION 'missing ingestion identity or time' USING ERRCODE='22023';
 END IF;
 WITH plan_guard AS MATERIALIZED (SELECT pg_catalog.set_config('plan_cache_mode','force_custom_plan',true)), inserted AS (
 INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,model,effort,conversation_id,correlation_id,url,action,characters,labels,policy_revision,collaborator_id,sensitivity,platform_id,decision_reason,files,"user",user_key,detector,catalog_revision,input_tokens,output_tokens,body_bytes,characters_known,session)
 SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,
  (SELECT collaborator_id FROM public.device_collaborators WHERE device_id=$2 AND bound_at<=$18::timestamptz AND expires_at>$18::timestamptz AND expires_at>now() AND $18::timestamptz >= $39::timestamptz),
  $19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$33
 FROM plan_guard WHERE NOT EXISTS(SELECT 1 FROM public.shadow_erased_events erased
 WHERE erased.organization_id=$1 AND erased.device_id=$2 AND erased.event_id=$3)
 ON CONFLICT DO NOTHING RETURNING organization_id,device_id,id
)

 SELECT i.organization_id,i.device_id,i.id INTO inserted_organization,inserted_device,inserted_event FROM inserted i;
 -- Keeping optional DML in separate statements avoids locking its tables
 -- for metadata-only facts. All statements stay in the caller's transaction.
 IF inserted_event IS NOT NULL AND $31::bytea IS NOT NULL
 AND $4::timestamptz+make_interval(days=>$32)>now() THEN
  INSERT INTO public.shadow_content(organization_id,device_id,event_id,encrypted,expires_at,event_occurred_at)
  VALUES(inserted_organization,inserted_device,inserted_event,$31::bytea,$4::timestamptz+make_interval(days=>$32),$4::timestamptz);
 END IF;
 IF inserted_event IS NOT NULL AND $34::text IS NOT NULL THEN
  INSERT INTO public.dlp_decisions(organization_id,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,occurred_at,expires_at)
  VALUES(inserted_organization,$7,$34::text,inserted_device,inserted_event,$35::text,$36::text,$37::jsonb,$4::timestamptz,$4::timestamptz+make_interval(days=>$38))
  ON CONFLICT DO NOTHING;
 END IF;
END
$pipeline$;
