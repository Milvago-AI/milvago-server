ALTER TABLE public.users ADD COLUMN recovery_retired boolean NOT NULL DEFAULT false;

CREATE FUNCTION public.protect_human_principal_retirement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $retirement$
BEGIN
 IF TG_OP='INSERT' THEN
  NEW.recovery_retired := false;
  RETURN NEW;
 END IF;
 IF TG_OP='DELETE' THEN
  IF OLD.recovery_retired THEN
   RAISE EXCEPTION 'retired principal is immutable' USING ERRCODE='42501';
  END IF;
  RETURN OLD;
 END IF;
 IF OLD.recovery_retired OR NEW.recovery_retired IS DISTINCT FROM OLD.recovery_retired THEN
  RAISE EXCEPTION 'principal retirement requires private recovery' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END;
$retirement$;
REVOKE ALL ON FUNCTION public.protect_human_principal_retirement() FROM PUBLIC;
CREATE TRIGGER human_principal_retirement BEFORE INSERT OR UPDATE OR DELETE ON public.users
 FOR EACH ROW EXECUTE FUNCTION public.protect_human_principal_retirement();
ALTER TABLE public.users ENABLE ALWAYS TRIGGER human_principal_retirement;

CREATE FUNCTION public.require_active_membership_principal() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $active$
BEGIN
 IF EXISTS(SELECT 1 FROM public.users WHERE id=NEW.user_id AND recovery_retired) THEN
  RAISE EXCEPTION 'retired principal cannot hold membership' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END;
$active$;
REVOKE ALL ON FUNCTION public.require_active_membership_principal() FROM PUBLIC;
CREATE TRIGGER membership_active_principal BEFORE INSERT OR UPDATE ON public.memberships
 FOR EACH ROW EXECUTE FUNCTION public.require_active_membership_principal();
ALTER TABLE public.memberships ENABLE ALWAYS TRIGGER membership_active_principal;

CREATE INDEX users_active_recovery_lookup ON public.users(id) WHERE NOT recovery_retired;
