CREATE FUNCTION public.prepare_historical_device_selection(
 tenant uuid,job_key uuid,session_digest bytea,authority_hash text,selection_token bytea,part_tokens bytea[],part_ciphers bytea[])
RETURNS void LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $selection_prepare$
DECLARE status jsonb; job public.historical_jobs%ROWTYPE; added bigint; existing integer; scopes integer;
BEGIN
 IF authority_hash !~ '^[0-9a-f]{64}$' OR octet_length(selection_token)<>32
 OR cardinality(part_tokens) NOT BETWEEN 0 AND 257 OR cardinality(part_ciphers)<>cardinality(part_tokens)
 OR (cardinality(part_tokens)>0 AND (array_ndims(part_tokens)<>1 OR array_ndims(part_ciphers)<>1
 OR array_lower(part_tokens,1)<>1 OR array_lower(part_ciphers,1)<>1)) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid historical selection';
 END IF;
 IF EXISTS(SELECT 1 FROM unnest(part_tokens,part_ciphers) w(token,cipher)
 WHERE token IS NULL OR cipher IS NULL OR octet_length(token)<>32
 OR (token<>decode(repeat('ff',32),'hex') AND substring(token FROM 2)<>decode(repeat('00',31),'hex'))
 OR CASE WHEN token=decode(repeat('ff',32),'hex') THEN octet_length(cipher)<>8767
 ELSE octet_length(cipher) NOT BETWEEN 60 AND 320028 OR (octet_length(cipher)-28)%32<>0 END)
 OR (SELECT count(DISTINCT value)<>cardinality(part_tokens) FROM unnest(part_tokens) value)
 OR (SELECT sum(octet_length(value))>335935 FROM unnest(part_ciphers) value) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid historical selection parts';
 END IF;
 status:=public.historical_job_status(tenant,job_key,session_digest);
 IF status IS NULL OR status->>'family'<>'conversations' OR status->>'state'<>'queued'
 OR status->>'authority'<>authority_hash THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical selection unavailable';
 END IF;
 IF public.historical_job_authority(tenant,session_digest,'conversations',(status->>'from')::timestamptz,
 (status->>'until')::timestamptz,(status->>'include_content')::boolean,(status->>'include_identity')::boolean)<>authority_hash THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical selection authority unavailable';
 END IF;
 SELECT * INTO job FROM public.historical_jobs WHERE organization_id=tenant AND job_id=job_key FOR UPDATE NOWAIT;
 IF NOT FOUND OR job.state<>'queued' OR job.checkpoint_index<>0 OR job.page_count<>0 OR job.expires_at<=clock_timestamp() THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical selection admission closed';
 END IF;
 IF cardinality(part_tokens)=0 THEN RETURN; END IF;
 -- Queued jobs have only their request and admission selections. A lost part
 -- must not turn a retry into a second charge or silently repair missing proof.
 IF job.used_bytes<>octet_length(job.request_cipher)+(SELECT coalesce(sum(octet_length(p.fact_cipher)+128),0)
 FROM public.historical_conversation_device_selections p WHERE p.organization_id=tenant AND p.job_id=job_key) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='historical selection accounting unavailable';
 END IF;
 SELECT count(*) INTO existing FROM public.historical_conversation_device_selections p
 WHERE p.organization_id=tenant AND p.job_id=job_key AND p.scope_token=selection_token;
 IF existing<>0 THEN
  IF existing<>cardinality(part_tokens) OR EXISTS(
   SELECT 1 FROM unnest(part_tokens,part_ciphers) w(token,cipher)
   LEFT JOIN public.historical_conversation_device_selections p ON p.organization_id=tenant AND p.job_id=job_key
   AND p.scope_token=selection_token AND p.event_token=w.token
   WHERE p.event_token IS NULL OR p.checkpoint_index<>1 OR p.fact_cipher<>w.cipher) THEN
   RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='historical selection conflicts';
  END IF;
  RETURN;
 END IF;
 SELECT count(DISTINCT scope_token) INTO scopes FROM public.historical_conversation_device_selections
 WHERE organization_id=tenant AND job_id=job_key;
 IF scopes>=2 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='historical selection scope exhausted'; END IF;
 SELECT sum(octet_length(value)+128) INTO added FROM unnest(part_ciphers) value;
 IF job.used_bytes>job.reserved_bytes-added THEN
  RAISE EXCEPTION USING ERRCODE='53300',CONSTRAINT='milvago_history_quota',MESSAGE='historical job quota exhausted';
 END IF;
 UPDATE public.historical_jobs SET used_bytes=used_bytes+added WHERE organization_id=tenant AND job_id=job_key;
 INSERT INTO public.historical_conversation_device_selections(organization_id,job_id,scope_token,event_token,checkpoint_index,fact_cipher)
 SELECT tenant,job_key,selection_token,w.token,1,w.cipher FROM unnest(part_tokens,part_ciphers)w(token,cipher);
END $selection_prepare$;

CREATE FUNCTION public.historical_device_selection_parts(
 tenant uuid,job_key uuid,session_digest bytea,authority_hash text,selection_token bytea,part_tokens bytea[])
RETURNS TABLE(event_token bytea,part_cipher bytea)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $selection_parts$
DECLARE status jsonb;
BEGIN
 IF authority_hash !~ '^[0-9a-f]{64}$' OR octet_length(selection_token)<>32 OR cardinality(part_tokens) NOT BETWEEN 1 AND 128
 OR array_ndims(part_tokens)<>1 OR array_lower(part_tokens,1)<>1
 OR EXISTS(SELECT 1 FROM unnest(part_tokens)value WHERE value IS NULL OR octet_length(value)<>32
 OR (value<>decode(repeat('ff',32),'hex') AND substring(value FROM 2)<>decode(repeat('00',31),'hex')))
 OR (SELECT count(DISTINCT value)<>cardinality(part_tokens) FROM unnest(part_tokens)value) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid historical selection range';
 END IF;
 status:=public.historical_job_status(tenant,job_key,session_digest);
 IF status IS NULL OR status->>'family'<>'conversations' OR status->>'state'<>'complete' OR status->>'authority'<>authority_hash THEN RETURN; END IF;
 IF public.historical_job_authority(tenant,session_digest,'conversations',(status->>'from')::timestamptz,
 (status->>'until')::timestamptz,(status->>'include_content')::boolean,(status->>'include_identity')::boolean)<>authority_hash THEN RETURN; END IF;
 RETURN QUERY SELECT p.event_token,p.fact_cipher FROM unnest(part_tokens)w(token)
 JOIN LATERAL(SELECT s.event_token,s.fact_cipher FROM public.historical_conversation_device_selections s
 WHERE s.organization_id=tenant AND s.job_id=job_key AND s.scope_token=selection_token
 AND s.event_token=w.token AND s.checkpoint_index=1 OFFSET 0)p ON true ORDER BY p.event_token;
END $selection_parts$;

REVOKE ALL ON FUNCTION public.prepare_historical_device_selection(uuid,uuid,bytea,text,bytea,bytea[],bytea[]),
 public.historical_device_selection_parts(uuid,uuid,bytea,text,bytea,bytea[]) FROM PUBLIC;
