CREATE TABLE IF NOT EXISTS public.recovery_journal_intents (
 instance text NOT NULL CHECK(instance ~ '^[0-9a-f]{32}$'),
 event_id text NOT NULL CHECK(event_id ~ '^[0-9a-f]{32}$'),
 envelope bytea NOT NULL CHECK(octet_length(envelope) BETWEEN 2 AND 65536),
 record bytea CHECK(octet_length(record) BETWEEN 2 AND 65536),
 record_hash bytea CHECK(octet_length(record_hash)=32),
 sequence bigint CHECK(sequence>0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK(isfinite(created_at)),
 -- No organization FK: an accepted erasure decision must survive its removal.
 organization_id uuid NOT NULL,
 PRIMARY KEY(instance,event_id), UNIQUE(instance,sequence),
 CHECK((record IS NULL AND record_hash IS NULL AND sequence IS NULL)
 OR(record IS NOT NULL AND record_hash IS NOT NULL AND sequence IS NOT NULL)),
 CHECK(((convert_from(envelope,'UTF8')::jsonb)->>'instance') IS NOT DISTINCT FROM instance),
 CHECK(((convert_from(envelope,'UTF8')::jsonb)->>'event') IS NOT DISTINCT FROM event_id),
 CHECK(record IS NULL OR record_hash=sha256(convert_to('milvago/recovery/hash/v1','UTF8')||decode('00','hex')||record)),
 CHECK(record IS NULL OR ((convert_from(record,'UTF8')::jsonb)->'envelope') IS NOT DISTINCT FROM convert_from(envelope,'UTF8')::jsonb),
 CHECK(record IS NULL OR (((convert_from(record,'UTF8')::jsonb)->>'sequence')::bigint) IS NOT DISTINCT FROM sequence)
);
ALTER TABLE public.recovery_journal_intents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_journal_intents FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS instance_scope ON public.recovery_journal_intents;
CREATE POLICY instance_scope ON public.recovery_journal_intents
 USING(instance=nullif(current_setting('milvago.recovery_instance',true),''))
 WITH CHECK(instance=nullif(current_setting('milvago.recovery_instance',true),''));
REVOKE ALL ON public.recovery_journal_intents FROM PUBLIC;

-- Ciphertext and event identity survive every retry. Only the first complete
-- signed receipt can be attached; journal GC needs its own restore-safe protocol.
CREATE OR REPLACE FUNCTION public.require_recovery_journal_intent_immutability() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $immutable$
BEGIN
 IF TG_OP<>'UPDATE' THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='recovery journal intents cannot be removed';
 END IF;
 IF OLD.record IS NOT NULL OR NEW.instance IS DISTINCT FROM OLD.instance OR NEW.event_id IS DISTINCT FROM OLD.event_id
 OR NEW.envelope IS DISTINCT FROM OLD.envelope OR NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
 OR NEW.record IS NULL OR NEW.record_hash IS NULL OR NEW.sequence IS NULL THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='recovery journal intent is immutable';
 END IF;
 IF EXISTS(SELECT 1 FROM public.recovery_journal_profile_rejections WHERE instance=OLD.instance AND event_id=OLD.event_id) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='a rejected recovery intent cannot be acknowledged';
 END IF;
 RETURN NEW;
END $immutable$;
REVOKE ALL ON FUNCTION public.require_recovery_journal_intent_immutability() FROM PUBLIC;
CREATE OR REPLACE TRIGGER recovery_journal_intent_no_rewrite BEFORE UPDATE OR DELETE ON public.recovery_journal_intents
 FOR EACH ROW EXECUTE FUNCTION public.require_recovery_journal_intent_immutability();
CREATE OR REPLACE TRIGGER recovery_journal_intent_no_truncate BEFORE TRUNCATE ON public.recovery_journal_intents
 FOR EACH STATEMENT EXECUTE FUNCTION public.require_recovery_journal_intent_immutability();
