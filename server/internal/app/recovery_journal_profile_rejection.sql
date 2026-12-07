CREATE TABLE public.recovery_journal_profile_rejections (
 instance text NOT NULL CHECK(instance ~ '^[0-9a-f]{32}$'),
 event_id text NOT NULL CHECK(event_id ~ '^[0-9a-f]{32}$'),
 envelope_hash bytea NOT NULL CHECK(octet_length(envelope_hash)=32),
 evidence bytea NOT NULL CHECK(octet_length(evidence) BETWEEN 2 AND 65536),
 PRIMARY KEY(instance,event_id)
);
ALTER TABLE public.recovery_journal_profile_rejections ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_journal_profile_rejections FORCE ROW LEVEL SECURITY;
CREATE POLICY instance_scope ON public.recovery_journal_profile_rejections
 USING(instance=nullif(current_setting('milvago.recovery_instance',true),''))
 WITH CHECK(instance=nullif(current_setting('milvago.recovery_instance',true),''));
REVOKE ALL ON public.recovery_journal_profile_rejections FROM PUBLIC;

-- The sender retains only legacy, non-permissive profile disposition. General
-- conditional evidence requires the private owner and is reverified by readers.
-- Delivery availability remains the sender's responsibility, never authority to
-- acknowledge an accepted decision or open application traffic.
CREATE FUNCTION public.require_recovery_profile_rejection() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $rejection$
DECLARE original bytea; general boolean;
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='recovery profile rejection is immutable';
 END IF;
 IF NEW.instance IS DISTINCT FROM nullif(current_setting('milvago.recovery_instance',true),'') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='recovery profile rejection instance mismatch';
 END IF;
 IF octet_length(NEW.envelope_hash)<>32 OR octet_length(NEW.evidence) NOT BETWEEN 2 AND 65536 THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery disposition evidence is out of bounds';
 END IF;
 general:=(convert_from(NEW.evidence,'UTF8')::jsonb) ? 'conditional';
 IF general AND current_user::regrole IS DISTINCT FROM (SELECT relowner FROM pg_catalog.pg_class WHERE oid='public.recovery_journal_profile_rejections'::regclass) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='general recovery disposition requires its private owner';
 END IF;
 SELECT envelope INTO original FROM public.recovery_journal_intents
 WHERE instance=NEW.instance AND event_id=NEW.event_id AND record IS NULL FOR SHARE;
 IF original IS NULL OR sha256(original) IS DISTINCT FROM NEW.envelope_hash THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery disposition does not name its pending intent';
 END IF;
 IF general THEN
  IF jsonb_typeof((convert_from(original,'UTF8')::jsonb)->'expected_hash') IS DISTINCT FROM 'string'
  OR ((convert_from(original,'UTF8')::jsonb)->>'expected_hash' ~ '^[0-9a-f]{64}$') IS NOT TRUE THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='general disposition requires a conditional intent';
  END IF;
 ELSIF (convert_from(original,'UTF8')::jsonb)->>'kind' IS DISTINCT FROM 'membership_profile' THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='only a pending profile proposal can use legacy rejection';
 END IF;
 RETURN NEW;
END $rejection$;
REVOKE ALL ON FUNCTION public.require_recovery_profile_rejection() FROM PUBLIC;
CREATE TRIGGER recovery_profile_rejection_no_rewrite BEFORE INSERT OR UPDATE OR DELETE ON public.recovery_journal_profile_rejections
 FOR EACH ROW EXECUTE FUNCTION public.require_recovery_profile_rejection();
CREATE TRIGGER recovery_profile_rejection_no_truncate BEFORE TRUNCATE ON public.recovery_journal_profile_rejections
 FOR EACH STATEMENT EXECUTE FUNCTION public.require_recovery_profile_rejection();
ALTER TABLE public.recovery_journal_profile_rejections ENABLE ALWAYS TRIGGER recovery_profile_rejection_no_rewrite;
ALTER TABLE public.recovery_journal_profile_rejections ENABLE ALWAYS TRIGGER recovery_profile_rejection_no_truncate;
