CREATE FUNCTION public.historical_conversation_dlp_receipt(
 tenant uuid,job_key uuid,session_digest bytea,authority_hash text,decision_key uuid,decision_at timestamptz,original_snapshot text)
RETURNS boolean LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $receipt$
DECLARE status jsonb;
BEGIN
 IF authority_hash !~ '^[0-9a-f]{64}$' OR NOT isfinite(decision_at)
 OR octet_length(original_snapshot) NOT BETWEEN 4 AND 12288
 OR original_snapshot !~ '^[0-9]+:[0-9]+:[0-9,]*$' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid historical DLP receipt';
 END IF;
 status:=public.historical_job_status(tenant,job_key,session_digest);
 IF status IS NULL OR status->>'state'<>'complete' OR status->>'family'<>'conversations'
 OR status->>'authority'<>authority_hash THEN RETURN false; END IF;
 -- The authenticated Go request supplies the original snapshot, never HTTP.
 -- This returns one visibility bit, with no registry row or XID grant.
 RETURN EXISTS(SELECT 1 FROM public.dlp_registry r WHERE r.organization_id=tenant AND r.id=decision_key
 AND r.occurred_at=decision_at AND pg_visible_in_snapshot(r.admitted_xid,original_snapshot::pg_snapshot));
END $receipt$;
REVOKE ALL ON FUNCTION public.historical_conversation_dlp_receipt(uuid,uuid,bytea,text,uuid,timestamptz,text) FROM PUBLIC;
