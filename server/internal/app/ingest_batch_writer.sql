CREATE OR REPLACE FUNCTION public.ingest_pipeline_facts(uuid,uuid,jsonb) RETURNS void
LANGUAGE plpgsql VOLATILE PARALLEL UNSAFE SECURITY INVOKER
SET search_path=pg_catalog SET plan_cache_mode=force_generic_plan
AS $pipeline$
DECLARE inserted_ids uuid[];
BEGIN
 IF $1 IS NULL OR $1 IS DISTINCT FROM nullif(pg_catalog.current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'ingestion organization context mismatch' USING ERRCODE='42501';
 END IF;
 IF $2 IS NULL OR jsonb_typeof($3) IS DISTINCT FROM 'array' THEN
  RAISE EXCEPTION 'invalid fact batch' USING ERRCODE='22023';
 END IF;
 IF jsonb_array_length($3) NOT BETWEEN 2 AND 100 THEN
  RAISE EXCEPTION 'invalid fact batch' USING ERRCODE='22023';
 END IF;
 @RETIREMENT@
 WITH plan_guard AS MATERIALIZED (
  SELECT pg_catalog.set_config('plan_cache_mode','force_custom_plan',true)
 ), @IDENTITIES@ inserted AS (
  INSERT INTO public.shadow_events(
   organization_id,device_id,id,occurred_at,kind,provider,source,tool,model,effort,conversation_id,correlation_id,url,
   action,characters,labels,policy_revision,collaborator_id,sensitivity,platform_id,decision_reason,files,
   "user",user_key,detector,catalog_revision,input_tokens,output_tokens,body_bytes,characters_known,session)
  SELECT $1,$2,f.id,f.occurred_at,f.kind,f.provider,f.source,f.tool,f.model,f.effort,f.conversation_id,f.correlation_id,f.url,
   f.action,f.characters,coalesce(f.labels,'null'::jsonb),f.policy_revision,@COLLABORATOR@,f.sensitivity,f.platform_id,f.decision_reason,f.files,
   @USER@,@USER_KEY@,f.detector,f.catalog_revision,f.input_tokens,f.output_tokens,f.body_bytes,f.characters_known,f.session
  FROM plan_guard CROSS JOIN ROWS FROM (jsonb_to_recordset($3) AS (
  id uuid, occurred_at timestamptz, kind text, provider text,
  source text, tool text, model text, effort text,
  conversation_id text, correlation_id text, url text, action text,
  characters integer, labels jsonb, policy_revision bigint, association_at timestamptz,
  sensitivity text, platform_id text, decision_reason text, files jsonb,
  sealed_user text, user_key text, detector text, catalog_revision bigint,
  input_tokens bigint, output_tokens bigint, body_bytes bigint, characters_known boolean,
  session text, identity_floor timestamptz
  )) WITH ORDINALITY AS f
  @BINDING@
  WHERE @ALLOWED@ AND NOT EXISTS (
   SELECT 1 FROM public.shadow_erased_events erased
   WHERE erased.organization_id=$1 AND erased.device_id=$2 AND erased.event_id=f.id
  )
  ORDER BY f.ordinality
  ON CONFLICT DO NOTHING RETURNING id
 )
 SELECT array_agg(id) INTO inserted_ids FROM inserted;
 IF inserted_ids IS NULL THEN RETURN; END IF;

 -- Keep the optional tables unlocked for metadata-only writes and replays.
 IF jsonb_path_exists($3,'$[*] ? (@.encrypted != null)') THEN
  INSERT INTO public.shadow_content(organization_id,device_id,event_id,encrypted,expires_at,event_occurred_at)
  SELECT $1,$2,f.id,decode(f.encrypted,'base64'),f.occurred_at+make_interval(days=>f.content_days),f.occurred_at
  FROM jsonb_to_recordset($3) AS f(id uuid,occurred_at timestamptz,encrypted text,content_days integer)
  WHERE f.id=ANY(inserted_ids) AND f.encrypted IS NOT NULL
   AND f.occurred_at+make_interval(days=>f.content_days)>now();
 END IF;
 IF jsonb_path_exists($3,'$[*] ? (@.fingerprint != null)') THEN
  INSERT INTO public.dlp_decisions(organization_id,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,occurred_at,expires_at)
  SELECT $1,f.source,f.fingerprint,$2,f.id,f.dlp_action,f.delivery,f.decisions,f.occurred_at,f.occurred_at+make_interval(days=>f.dlp_days)
  FROM jsonb_to_recordset($3) AS f(id uuid,source text,occurred_at timestamptz,fingerprint text,dlp_action text,delivery text,decisions jsonb,dlp_days integer)
  WHERE f.id=ANY(inserted_ids) AND f.fingerprint IS NOT NULL
  ON CONFLICT DO NOTHING;
 END IF;
END
$pipeline$;
