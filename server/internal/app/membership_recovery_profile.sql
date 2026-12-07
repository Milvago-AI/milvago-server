CREATE TABLE public.membership_recovery_profile (
 singleton pg_catalog.bool PRIMARY KEY DEFAULT true CHECK(singleton),
 epoch pg_catalog.uuid NOT NULL UNIQUE CHECK(epoch<>'00000000-0000-0000-0000-000000000000'::pg_catalog.uuid)
);
ALTER TABLE public.membership_recovery_profile ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.membership_recovery_profile FORCE ROW LEVEL SECURITY;
CREATE POLICY profile_owner ON public.membership_recovery_profile USING(true) WITH CHECK(true);
REVOKE ALL ON public.membership_recovery_profile FROM PUBLIC;
INSERT INTO public.membership_recovery_profile(singleton,epoch) VALUES(true,pg_catalog.gen_random_uuid());

CREATE OR REPLACE FUNCTION public.refuse_membership_recovery_profile_change()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $profile$
BEGIN
 RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='membership recovery profile is immutable';
END $profile$;
REVOKE ALL ON FUNCTION public.refuse_membership_recovery_profile_change() FROM PUBLIC;
CREATE TRIGGER membership_recovery_profile_no_rewrite BEFORE UPDATE OR DELETE ON public.membership_recovery_profile
 FOR EACH ROW EXECUTE FUNCTION public.refuse_membership_recovery_profile_change();
CREATE TRIGGER membership_recovery_profile_no_truncate BEFORE TRUNCATE ON public.membership_recovery_profile
 FOR EACH STATEMENT EXECUTE FUNCTION public.refuse_membership_recovery_profile_change();
ALTER TABLE public.membership_recovery_profile ENABLE ALWAYS TRIGGER membership_recovery_profile_no_rewrite;
ALTER TABLE public.membership_recovery_profile ENABLE ALWAYS TRIGGER membership_recovery_profile_no_truncate;
