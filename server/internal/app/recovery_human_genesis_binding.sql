CREATE TABLE public.recovery_human_genesis_binding (
 instance text PRIMARY KEY CHECK(instance ~ '^[0-9a-f]{32}$'),
 epoch uuid NOT NULL CHECK(epoch<>'00000000-0000-0000-0000-000000000000'::uuid),
 root uuid NOT NULL CHECK(root<>'00000000-0000-0000-0000-000000000000'::uuid),
 sequence bigint NOT NULL CHECK(sequence>0),
 record_hash bytea NOT NULL CHECK(octet_length(record_hash)=32),
 graph_hash bytea NOT NULL CHECK(octet_length(graph_hash)=32),
 parts integer NOT NULL CHECK(parts BETWEEN 1 AND 2048)
);
ALTER TABLE public.recovery_human_genesis_binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_human_genesis_binding FORCE ROW LEVEL SECURITY;
CREATE POLICY instance_scope ON public.recovery_human_genesis_binding
 USING(instance=nullif(current_setting('milvago.recovery_instance',true),''))
 WITH CHECK(instance=nullif(current_setting('milvago.recovery_instance',true),''));
REVOKE ALL ON public.recovery_human_genesis_binding FROM PUBLIC;
CREATE FUNCTION public.refuse_recovery_human_genesis_binding_change()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $human_binding$
BEGIN
 RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='human genesis binding is immutable';
END $human_binding$;
REVOKE ALL ON FUNCTION public.refuse_recovery_human_genesis_binding_change() FROM PUBLIC;
CREATE TRIGGER recovery_human_genesis_binding_no_rewrite BEFORE UPDATE OR DELETE ON public.recovery_human_genesis_binding
 FOR EACH ROW EXECUTE FUNCTION public.refuse_recovery_human_genesis_binding_change();
CREATE TRIGGER recovery_human_genesis_binding_no_truncate BEFORE TRUNCATE ON public.recovery_human_genesis_binding
 FOR EACH STATEMENT EXECUTE FUNCTION public.refuse_recovery_human_genesis_binding_change();
ALTER TABLE public.recovery_human_genesis_binding ENABLE ALWAYS TRIGGER recovery_human_genesis_binding_no_rewrite;
ALTER TABLE public.recovery_human_genesis_binding ENABLE ALWAYS TRIGGER recovery_human_genesis_binding_no_truncate;
