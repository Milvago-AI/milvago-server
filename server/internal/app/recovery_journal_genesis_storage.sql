-- Capture the unique opaque genesis with its signed journal record. A receipt
-- is data to replay, never permission to serve before complete reconciliation.
CREATE TABLE IF NOT EXISTS public.recovery_journal_human_genesis (
 instance text PRIMARY KEY CHECK(instance ~ '^[0-9a-f]{32}$'),
 sequence bigint NOT NULL CHECK(sequence>0),
 record bytea NOT NULL CHECK(octet_length(record) BETWEEN 2 AND 65536),
 record_hash bytea NOT NULL CHECK(octet_length(record_hash)=32),
 CHECK(record_hash=sha256(convert_to('milvago/recovery/hash/v1','UTF8')||decode('00','hex')||record)),
 CHECK(((convert_from(record,'UTF8')::jsonb)->'envelope'->>'instance') IS NOT DISTINCT FROM instance),
 CHECK((((convert_from(record,'UTF8')::jsonb)->>'sequence')::bigint) IS NOT DISTINCT FROM sequence),
 CHECK(((convert_from(record,'UTF8')::jsonb)->'envelope'->>'kind') IS NOT DISTINCT FROM 'human_genesis')
);
ALTER TABLE public.recovery_journal_human_genesis ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_journal_human_genesis FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS instance_scope ON public.recovery_journal_human_genesis;
CREATE POLICY instance_scope ON public.recovery_journal_human_genesis
 USING(instance=nullif(current_setting('milvago.recovery_instance',true),''))
 WITH CHECK(instance=nullif(current_setting('milvago.recovery_instance',true),''));
REVOKE ALL ON public.recovery_journal_human_genesis FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.capture_recovery_journal_human_genesis() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $genesis$
BEGIN
 IF TG_OP<>'INSERT' OR TG_RELID<>'public.recovery_journal_records'::regclass
 OR NEW.instance IS DISTINCT FROM nullif(current_setting('milvago.recovery_instance',true),'') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='human genesis capture context is unavailable';
 END IF;
 IF (convert_from(NEW.record,'UTF8')::jsonb)->'envelope'->>'kind'='human_genesis' THEN
  IF NOT ((convert_from(NEW.record,'UTF8')::jsonb)->'envelope' ? 'expected_hash')
  OR NOT EXISTS(SELECT 1 FROM public.recovery_journal_membership_profile WHERE instance=NEW.instance AND sequence<NEW.sequence) THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='human genesis requires its accepted generation profile';
  END IF;
  INSERT INTO public.recovery_journal_human_genesis(instance,sequence,record,record_hash)
  VALUES(NEW.instance,NEW.sequence,NEW.record,NEW.record_hash);
 END IF;
 RETURN NEW;
END $genesis$;
REVOKE ALL ON FUNCTION public.capture_recovery_journal_human_genesis() FROM PUBLIC;
CREATE OR REPLACE TRIGGER recovery_journal_genesis_capture AFTER INSERT ON public.recovery_journal_records
 FOR EACH ROW EXECUTE FUNCTION public.capture_recovery_journal_human_genesis();
ALTER TABLE public.recovery_journal_records ENABLE ALWAYS TRIGGER recovery_journal_genesis_capture;
CREATE OR REPLACE TRIGGER recovery_journal_genesis_no_rewrite BEFORE UPDATE OR DELETE ON public.recovery_journal_human_genesis
 FOR EACH ROW EXECUTE FUNCTION public.refuse_recovery_journal_rewrite();
CREATE OR REPLACE TRIGGER recovery_journal_genesis_no_truncate BEFORE TRUNCATE ON public.recovery_journal_human_genesis
 FOR EACH STATEMENT EXECUTE FUNCTION public.refuse_recovery_journal_rewrite();
ALTER TABLE public.recovery_journal_human_genesis ENABLE ALWAYS TRIGGER recovery_journal_genesis_no_rewrite;
ALTER TABLE public.recovery_journal_human_genesis ENABLE ALWAYS TRIGGER recovery_journal_genesis_no_truncate;
