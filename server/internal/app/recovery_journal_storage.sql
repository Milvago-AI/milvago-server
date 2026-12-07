CREATE TABLE IF NOT EXISTS public.recovery_journal_identity (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 instance text NOT NULL UNIQUE CHECK(instance ~ '^[0-9a-f]{32}$')
);
ALTER TABLE public.recovery_journal_identity ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_journal_identity FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS configured_instance ON public.recovery_journal_identity;
CREATE POLICY configured_instance ON public.recovery_journal_identity USING(true) WITH CHECK(true);
REVOKE ALL ON public.recovery_journal_identity FROM PUBLIC;

CREATE TABLE IF NOT EXISTS public.recovery_journal_records (
 instance text NOT NULL REFERENCES public.recovery_journal_identity(instance),
 sequence bigint NOT NULL CHECK(sequence>0),
 event_id text NOT NULL CHECK(event_id ~ '^[0-9a-f]{32}$'),
 signing_key text NOT NULL CHECK(signing_key ~ '^[0-9a-f]{32}$'),
 record bytea NOT NULL CHECK(octet_length(record) BETWEEN 2 AND 65536),
 record_hash bytea NOT NULL CHECK(octet_length(record_hash)=32),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK(isfinite(created_at)),
 PRIMARY KEY(instance,sequence), UNIQUE(instance,event_id),
 CHECK(record_hash=sha256(convert_to('milvago/recovery/hash/v1','UTF8')||decode('00','hex')||record)),
 CHECK(((convert_from(record,'UTF8')::jsonb)->'envelope'->>'instance') IS NOT DISTINCT FROM instance),
 CHECK(((convert_from(record,'UTF8')::jsonb)->'envelope'->>'event') IS NOT DISTINCT FROM event_id),
 CHECK(((convert_from(record,'UTF8')::jsonb)->>'signing_key') IS NOT DISTINCT FROM signing_key),
 CHECK((((convert_from(record,'UTF8')::jsonb)->>'sequence')::bigint) IS NOT DISTINCT FROM sequence)
);
ALTER TABLE public.recovery_journal_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_journal_records FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS instance_scope ON public.recovery_journal_records;
CREATE POLICY instance_scope ON public.recovery_journal_records
 USING(instance=nullif(current_setting('milvago.recovery_instance',true),''))
 WITH CHECK(instance=nullif(current_setting('milvago.recovery_instance',true),''));
REVOKE ALL ON public.recovery_journal_records FROM PUBLIC;

-- One opaque binding per configured instance. Its copy is captured in the same
-- transaction as the signed record, so reads never scan retained journal history.
CREATE TABLE IF NOT EXISTS public.recovery_journal_membership_profile (
 instance text PRIMARY KEY CHECK(instance ~ '^[0-9a-f]{32}$'),
 sequence bigint NOT NULL CHECK(sequence>0),
 record bytea NOT NULL CHECK(octet_length(record) BETWEEN 2 AND 65536),
 record_hash bytea NOT NULL CHECK(octet_length(record_hash)=32),
 CHECK(record_hash=sha256(convert_to('milvago/recovery/hash/v1','UTF8')||decode('00','hex')||record)),
 CHECK(((convert_from(record,'UTF8')::jsonb)->'envelope'->>'instance') IS NOT DISTINCT FROM instance),
 CHECK((((convert_from(record,'UTF8')::jsonb)->>'sequence')::bigint) IS NOT DISTINCT FROM sequence),
 CHECK(((convert_from(record,'UTF8')::jsonb)->'envelope'->>'kind') IS NOT DISTINCT FROM 'membership_profile')
);
ALTER TABLE public.recovery_journal_membership_profile ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_journal_membership_profile FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS instance_scope ON public.recovery_journal_membership_profile;
CREATE POLICY instance_scope ON public.recovery_journal_membership_profile
 USING(instance=nullif(current_setting('milvago.recovery_instance',true),''))
 WITH CHECK(instance=nullif(current_setting('milvago.recovery_instance',true),''));
REVOKE ALL ON public.recovery_journal_membership_profile FROM PUBLIC;

-- A sequence is committed with its predecessor, not allocated from a sequence
-- object whose rollback gaps would make complete replay ambiguous.
CREATE OR REPLACE FUNCTION public.require_recovery_journal_append() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $append$
DECLARE last_sequence bigint; last_hash bytea; previous text; envelope jsonb; expected_sequence text;
BEGIN
 IF TG_OP<>'INSERT' OR NEW.instance IS DISTINCT FROM nullif(current_setting('milvago.recovery_instance',true),'') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='recovery journal instance scope is unavailable';
 END IF;
 -- CHECK constraints run after BEFORE triggers. Bound the opaque input before
 -- taking the chain lock or invoking either the UTF8 or JSON decoder.
 IF NEW.sequence IS NULL OR NEW.sequence<1 OR NEW.record IS NULL
 OR octet_length(NEW.record) NOT BETWEEN 2 AND 65536
 OR NEW.record_hash IS NULL OR octet_length(NEW.record_hash)<>32 THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal record is outside its structural bounds';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('milvago/recovery/journal/'||NEW.instance,0));
 SELECT r.sequence,r.record_hash INTO last_sequence,last_hash FROM public.recovery_journal_records r
 WHERE r.instance=NEW.instance ORDER BY r.sequence DESC LIMIT 1;
 previous:=(convert_from(NEW.record,'UTF8')::jsonb)->>'previous';
 IF NEW.sequence<>coalesce(last_sequence,0)+1 OR previous IS DISTINCT FROM coalesce(encode(last_hash,'hex'),repeat('0',64)) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal append is not contiguous';
 END IF;
 envelope:=(convert_from(NEW.record,'UTF8')::jsonb)->'envelope';
 IF envelope->>'kind'='human_graph_chunk' AND (envelope ? 'expected_hash' OR envelope ? 'expected_sequence'
 OR NOT EXISTS(SELECT 1 FROM public.recovery_journal_membership_profile WHERE instance=NEW.instance)) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='human graph fragments require a bound profile and no conditional predecessor';
 END IF;
 IF envelope->>'kind'='human_change' AND (NOT(envelope ? 'expected_hash') OR NOT(envelope ? 'expected_sequence')
 OR NOT EXISTS(SELECT 1 FROM public.recovery_journal_membership_profile WHERE instance=NEW.instance AND sequence<NEW.sequence)
 OR NOT EXISTS(SELECT 1 FROM public.recovery_journal_human_genesis WHERE instance=NEW.instance AND sequence<NEW.sequence)) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='human change requires accepted profile, genesis and exact predecessor';
 END IF;
 IF envelope->>'kind'='human_genesis' AND (NOT(envelope ? 'expected_hash')
 OR NOT EXISTS(SELECT 1 FROM public.recovery_journal_membership_profile WHERE instance=NEW.instance AND sequence<NEW.sequence)) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='human genesis requires its accepted profile and exact predecessor';
 END IF;
 IF envelope->>'kind'='membership_profile' AND NOT(envelope ? 'expected_hash') THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='membership profile requires its expected predecessor';
 END IF;
 IF envelope ? 'expected_hash' THEN
  IF jsonb_typeof(envelope->'expected_hash') IS DISTINCT FROM 'string'
   OR envelope->>'expected_hash' IS DISTINCT FROM previous THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal expected predecessor does not match';
  END IF;
  IF NEW.sequence=1 THEN
   IF envelope ? 'expected_sequence' THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal initial expectation is not canonical';
   END IF;
  ELSE
   expected_sequence:=envelope->>'expected_sequence';
   IF jsonb_typeof(envelope->'expected_sequence') IS DISTINCT FROM 'number'
    OR expected_sequence !~ '^[1-9][0-9]{0,18}$' THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal expected sequence is invalid';
   END IF;
   IF expected_sequence::numeric<>NEW.sequence-1 THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal expected sequence does not match';
   END IF;
  END IF;
 ELSIF envelope ? 'expected_sequence' THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal expected hash is missing';
 END IF;
 RETURN NEW;
END $append$;
REVOKE ALL ON FUNCTION public.require_recovery_journal_append() FROM PUBLIC;
CREATE OR REPLACE TRIGGER recovery_journal_append BEFORE INSERT ON public.recovery_journal_records
 FOR EACH ROW EXECUTE FUNCTION public.require_recovery_journal_append();

CREATE OR REPLACE FUNCTION public.refuse_recovery_journal_rewrite() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $immutable$
BEGIN
 RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='recovery journal records are append only';
END $immutable$;
REVOKE ALL ON FUNCTION public.refuse_recovery_journal_rewrite() FROM PUBLIC;
CREATE OR REPLACE TRIGGER recovery_journal_no_rewrite BEFORE UPDATE OR DELETE ON public.recovery_journal_records
 FOR EACH ROW EXECUTE FUNCTION public.refuse_recovery_journal_rewrite();
CREATE OR REPLACE TRIGGER recovery_journal_no_truncate BEFORE TRUNCATE ON public.recovery_journal_records
 FOR EACH STATEMENT EXECUTE FUNCTION public.refuse_recovery_journal_rewrite();

CREATE OR REPLACE FUNCTION public.capture_recovery_journal_membership_profile() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $capture$
BEGIN
 IF TG_OP<>'INSERT' OR TG_RELID<>'public.recovery_journal_records'::regclass
 OR NEW.instance IS DISTINCT FROM nullif(current_setting('milvago.recovery_instance',true),'') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='membership profile capture context is unavailable';
 END IF;
 IF (convert_from(NEW.record,'UTF8')::jsonb)->'envelope'->>'kind'='membership_profile' THEN
  INSERT INTO public.recovery_journal_membership_profile(instance,sequence,record,record_hash)
  VALUES(NEW.instance,NEW.sequence,NEW.record,NEW.record_hash);
 END IF;
 RETURN NEW;
END $capture$;
REVOKE ALL ON FUNCTION public.capture_recovery_journal_membership_profile() FROM PUBLIC;
CREATE OR REPLACE TRIGGER recovery_journal_profile_capture AFTER INSERT ON public.recovery_journal_records
 FOR EACH ROW EXECUTE FUNCTION public.capture_recovery_journal_membership_profile();
ALTER TABLE public.recovery_journal_records ENABLE ALWAYS TRIGGER recovery_journal_profile_capture;
CREATE OR REPLACE TRIGGER recovery_journal_profile_no_rewrite BEFORE UPDATE OR DELETE ON public.recovery_journal_membership_profile
 FOR EACH ROW EXECUTE FUNCTION public.refuse_recovery_journal_rewrite();
CREATE OR REPLACE TRIGGER recovery_journal_profile_no_truncate BEFORE TRUNCATE ON public.recovery_journal_membership_profile
 FOR EACH STATEMENT EXECUTE FUNCTION public.refuse_recovery_journal_rewrite();
ALTER TABLE public.recovery_journal_membership_profile ENABLE ALWAYS TRIGGER recovery_journal_profile_no_rewrite;
ALTER TABLE public.recovery_journal_membership_profile ENABLE ALWAYS TRIGGER recovery_journal_profile_no_truncate;
