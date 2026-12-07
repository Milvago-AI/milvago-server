CREATE TABLE public.recovery_human_replay_cache (
 instance text NOT NULL CHECK(instance ~ '^[0-9a-f]{32}$'),
 part integer NOT NULL CHECK(part BETWEEN -1 AND 2047),
 sequence bigint NOT NULL CHECK(sequence>0),
 record bytea NOT NULL CHECK(octet_length(record) BETWEEN 2 AND 65536),
 record_hash bytea NOT NULL CHECK(octet_length(record_hash)=32),
 PRIMARY KEY(instance,part)
);
ALTER TABLE public.recovery_human_replay_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_human_replay_cache FORCE ROW LEVEL SECURITY;
CREATE POLICY instance_scope ON public.recovery_human_replay_cache
 USING(instance=nullif(current_setting('milvago.recovery_instance',true),''))
 WITH CHECK(instance=nullif(current_setting('milvago.recovery_instance',true),''));
REVOKE ALL ON public.recovery_human_replay_cache FROM PUBLIC;
CREATE FUNCTION public.refuse_recovery_human_replay_cache_change()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $cache$
BEGIN
 RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='human recovery ciphertext is immutable';
END $cache$;
REVOKE ALL ON FUNCTION public.refuse_recovery_human_replay_cache_change() FROM PUBLIC;
CREATE TRIGGER recovery_human_replay_cache_no_rewrite BEFORE UPDATE OR DELETE ON public.recovery_human_replay_cache
 FOR EACH ROW EXECUTE FUNCTION public.refuse_recovery_human_replay_cache_change();
CREATE TRIGGER recovery_human_replay_cache_no_truncate BEFORE TRUNCATE ON public.recovery_human_replay_cache
 FOR EACH STATEMENT EXECUTE FUNCTION public.refuse_recovery_human_replay_cache_change();
ALTER TABLE public.recovery_human_replay_cache ENABLE ALWAYS TRIGGER recovery_human_replay_cache_no_rewrite;
ALTER TABLE public.recovery_human_replay_cache ENABLE ALWAYS TRIGGER recovery_human_replay_cache_no_truncate;
