CREATE TABLE public.recovery_membership_binding (
 instance text PRIMARY KEY CHECK(instance ~ '^[0-9a-f]{32}$'),
 epoch uuid NOT NULL CHECK(epoch<>'00000000-0000-0000-0000-000000000000'::uuid),
 sequence bigint NOT NULL CHECK(sequence>0),
 record_hash bytea NOT NULL CHECK(octet_length(record_hash)=32)
);
ALTER TABLE public.recovery_membership_binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_membership_binding FORCE ROW LEVEL SECURITY;
CREATE POLICY instance_scope ON public.recovery_membership_binding
 USING(instance=nullif(current_setting('milvago.recovery_instance',true),''))
 WITH CHECK(instance=nullif(current_setting('milvago.recovery_instance',true),''));
REVOKE ALL ON public.recovery_membership_binding FROM PUBLIC;
CREATE OR REPLACE FUNCTION public.refuse_recovery_membership_binding_change()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $binding$
BEGIN
 RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='recovery membership binding is immutable';
END $binding$;
REVOKE ALL ON FUNCTION public.refuse_recovery_membership_binding_change() FROM PUBLIC;
CREATE TRIGGER recovery_membership_binding_no_rewrite BEFORE UPDATE OR DELETE ON public.recovery_membership_binding
 FOR EACH ROW EXECUTE FUNCTION public.refuse_recovery_membership_binding_change();
CREATE TRIGGER recovery_membership_binding_no_truncate BEFORE TRUNCATE ON public.recovery_membership_binding
 FOR EACH STATEMENT EXECUTE FUNCTION public.refuse_recovery_membership_binding_change();
ALTER TABLE public.recovery_membership_binding ENABLE ALWAYS TRIGGER recovery_membership_binding_no_rewrite;
ALTER TABLE public.recovery_membership_binding ENABLE ALWAYS TRIGGER recovery_membership_binding_no_truncate;
