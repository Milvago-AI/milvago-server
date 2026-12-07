CREATE FUNCTION public.historical_conversation_member_page(
 tenant uuid,job_key uuid,session_digest bytea,authority_hash text,group_token bytea,after_ordinal bigint,requested integer)
RETURNS TABLE(event_token bytea,checkpoint bigint,member_cipher bytea)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $members$
DECLARE status jsonb; ceiling bigint;
BEGIN
 IF octet_length(group_token)<>32 OR authority_hash !~ '^[0-9a-f]{64}$'
 OR after_ordinal NOT BETWEEN 0 AND 1099511627775 OR requested NOT BETWEEN 1 AND 128
 OR after_ordinal+requested>1099511627776 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid historical conversation member range';
 END IF;
 -- This reuses the current actor/session/permission/MFA and privacy-pin checks.
 -- The Go renderer must additionally validate the exact authenticated header,
 -- current authority/floors and ordinal continuity before decrypting any row.
 status:=public.historical_job_status(tenant,job_key,session_digest);
 IF status IS NULL OR status->>'state'<>'complete' OR status->>'family'<>'conversations'
 OR status->>'authority'<>authority_hash THEN RETURN; END IF;
 SELECT j.checkpoint_index INTO ceiling FROM public.historical_jobs j
 WHERE j.organization_id=tenant AND j.job_id=job_key AND j.state='complete' AND j.authority=authority_hash;
 IF ceiling IS NULL THEN RETURN; END IF;
 RETURN QUERY SELECT p.event_token,p.checkpoint_index,p.fact_cipher
 FROM public.historical_conversation_members p
 WHERE p.organization_id=tenant AND p.job_id=job_key AND p.scope_token=group_token
 AND p.event_token>(decode(repeat('00',24),'hex')||int8send(after_ordinal))
 AND p.checkpoint_index BETWEEN 1 AND ceiling
 ORDER BY p.event_token LIMIT requested;
END $members$;
REVOKE ALL ON FUNCTION public.historical_conversation_member_page(uuid,uuid,bytea,text,bytea,bigint,integer) FROM PUBLIC;
