-- Installed only by the private, fenced authority controller. The ordinary
-- serving migration must not activate a partially implemented grant protocol.
CREATE TABLE public.recovery_human_authority_state (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 instance text NOT NULL CHECK(instance ~ '^[0-9a-f]{32}$'),
 profile uuid NOT NULL CHECK(profile<>'00000000-0000-0000-0000-000000000000'::uuid),
 revision bigint NOT NULL CHECK(revision>=0),
 pending_event text CHECK(pending_event ~ '^[0-9a-f]{32}$'),
 pending_hash bytea CHECK(octet_length(pending_hash)=32),
 pending_revision bigint CHECK(pending_revision>=0),
 pending_boot text CHECK(pending_boot ~ '^[0-9a-f]{32}$'),
 CHECK((pending_event IS NULL AND pending_hash IS NULL AND pending_revision IS NULL AND pending_boot IS NULL)
 OR(pending_event IS NOT NULL AND pending_hash IS NOT NULL AND pending_revision IS NOT NULL AND pending_boot IS NOT NULL AND pending_revision=revision))
);
ALTER TABLE public.recovery_human_authority_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_human_authority_state FORCE ROW LEVEL SECURITY;
CREATE POLICY authority_owner ON public.recovery_human_authority_state USING(true) WITH CHECK(true);
REVOKE ALL ON public.recovery_human_authority_state FROM PUBLIC;

CREATE TABLE public.recovery_human_authority_outcomes (
 instance text NOT NULL CHECK(instance ~ '^[0-9a-f]{32}$'),
 event_id text NOT NULL CHECK(event_id ~ '^[0-9a-f]{32}$'),
 profile uuid NOT NULL CHECK(profile<>'00000000-0000-0000-0000-000000000000'::uuid),
 boot text NOT NULL CHECK(boot ~ '^[0-9a-f]{32}$'),
 revision bigint NOT NULL CHECK(revision>=0),
 outcome text NOT NULL CHECK(outcome='rejected'),
 envelope_hash bytea NOT NULL CHECK(octet_length(envelope_hash)=32),
 evidence_hash bytea NOT NULL CHECK(octet_length(evidence_hash)=32),
 PRIMARY KEY(instance,event_id)
);
ALTER TABLE public.recovery_human_authority_outcomes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_human_authority_outcomes FORCE ROW LEVEL SECURITY;
CREATE POLICY authority_owner ON public.recovery_human_authority_outcomes USING(true) WITH CHECK(true);
REVOKE ALL ON public.recovery_human_authority_outcomes FROM PUBLIC;

CREATE FUNCTION public.guard_recovery_human_authority_state() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $state$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.revision<>0 OR NEW.pending_event IS NOT NULL OR NEW.pending_hash IS NOT NULL
   OR NEW.pending_revision IS NOT NULL OR NEW.pending_boot IS NOT NULL THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='invalid initial human authority state';
  END IF;
  RETURN NEW;
 END IF;
 IF TG_OP<>'UPDATE' THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='human authority state cannot be removed';
 END IF;
 IF NEW.singleton IS DISTINCT FROM OLD.singleton OR NEW.instance IS DISTINCT FROM OLD.instance
 OR NEW.profile IS DISTINCT FROM OLD.profile THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='human authority scope is immutable';
 END IF;
 IF OLD.pending_event IS NULL THEN
  IF NEW.pending_event IS NULL AND NEW.revision=OLD.revision+1
   AND NEW.pending_hash IS NULL AND NEW.pending_revision IS NULL AND NEW.pending_boot IS NULL THEN
   RETURN NEW;
  END IF;
  IF NEW.revision=OLD.revision AND NEW.pending_event IS NOT NULL
   AND NEW.pending_revision=OLD.revision AND NEW.pending_hash IS NOT NULL AND NEW.pending_boot IS NOT NULL
   AND NOT EXISTS(SELECT 1 FROM ONLY public.recovery_human_authority_outcomes
    WHERE instance=NEW.instance AND event_id=NEW.pending_event)
   AND EXISTS(SELECT 1 FROM ONLY public.recovery_journal_intents
    WHERE instance=NEW.instance AND event_id=NEW.pending_event AND record IS NULL
    AND sha256(envelope)=NEW.pending_hash)
   AND NOT EXISTS(SELECT 1 FROM ONLY public.recovery_journal_profile_rejections
    WHERE instance=NEW.instance AND event_id=NEW.pending_event) THEN
   RETURN NEW;
  END IF;
 ELSIF NEW.revision=OLD.revision AND NEW.pending_event IS NULL AND NEW.pending_hash IS NULL
  AND NEW.pending_revision IS NULL AND NEW.pending_boot IS NULL
  AND EXISTS(SELECT 1 FROM ONLY public.recovery_human_authority_outcomes
   WHERE instance=OLD.instance AND event_id=OLD.pending_event AND profile=OLD.profile
   AND boot=OLD.pending_boot AND revision=OLD.revision AND envelope_hash=OLD.pending_hash AND outcome='rejected') THEN
  RETURN NEW;
 END IF;
 RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='invalid human authority transition';
END $state$;
REVOKE ALL ON FUNCTION public.guard_recovery_human_authority_state() FROM PUBLIC;
CREATE TRIGGER human_authority_state_no_rewrite BEFORE INSERT OR UPDATE OR DELETE ON public.recovery_human_authority_state
 FOR EACH ROW EXECUTE FUNCTION public.guard_recovery_human_authority_state();
CREATE TRIGGER human_authority_state_no_truncate BEFORE TRUNCATE ON public.recovery_human_authority_state
 FOR EACH STATEMENT EXECUTE FUNCTION public.guard_recovery_human_authority_state();
ALTER TABLE public.recovery_human_authority_state ENABLE ALWAYS TRIGGER human_authority_state_no_rewrite;
ALTER TABLE public.recovery_human_authority_state ENABLE ALWAYS TRIGGER human_authority_state_no_truncate;

CREATE FUNCTION public.guard_recovery_human_authority_outcome() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $outcome$
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='human authority outcome is immutable';
 END IF;
 IF NEW.outcome IS DISTINCT FROM 'rejected'
 OR NOT EXISTS(SELECT 1 FROM ONLY public.recovery_human_authority_state
  WHERE singleton AND instance=NEW.instance AND profile=NEW.profile AND pending_event=NEW.event_id
  AND pending_hash=NEW.envelope_hash AND pending_boot=NEW.boot AND revision=NEW.revision AND pending_revision=NEW.revision)
 OR NOT EXISTS(SELECT 1 FROM public.recovery_journal_profile_rejections r
  JOIN public.recovery_journal_intents i USING(instance,event_id)
  WHERE r.instance=NEW.instance AND r.event_id=NEW.event_id AND i.record IS NULL
  AND r.envelope_hash=NEW.envelope_hash AND sha256(r.evidence)=NEW.evidence_hash) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='human authority outcome lacks its exact pending disposition';
 END IF;
 RETURN NEW;
END $outcome$;
REVOKE ALL ON FUNCTION public.guard_recovery_human_authority_outcome() FROM PUBLIC;
CREATE TRIGGER human_authority_outcome_no_rewrite BEFORE INSERT OR UPDATE OR DELETE ON public.recovery_human_authority_outcomes
 FOR EACH ROW EXECUTE FUNCTION public.guard_recovery_human_authority_outcome();
CREATE TRIGGER human_authority_outcome_no_truncate BEFORE TRUNCATE ON public.recovery_human_authority_outcomes
 FOR EACH STATEMENT EXECUTE FUNCTION public.guard_recovery_human_authority_outcome();
ALTER TABLE public.recovery_human_authority_outcomes ENABLE ALWAYS TRIGGER human_authority_outcome_no_rewrite;
ALTER TABLE public.recovery_human_authority_outcomes ENABLE ALWAYS TRIGGER human_authority_outcome_no_truncate;

-- The effective function owner is not an escape hatch: a runtime caller can
-- reach a human write through another SECURITY DEFINER function. Every origin,
-- including the owner, observes the same durable pending state.
CREATE FUNCTION public.require_recovery_human_authority_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $write$
DECLARE active text; version bigint; bound_profile uuid;
BEGIN
 IF TG_LEVEL<>'STATEMENT' OR TG_WHEN<>'BEFORE' OR TG_TABLE_SCHEMA<>'public'
 OR TG_TABLE_NAME NOT IN('app_config','organizations','users','memberships','roles','settings','ldap_directories','sso_domains') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='invalid human authority write guard';
 END IF;
 SELECT pending_event,revision,profile INTO active,version,bound_profile
 FROM ONLY public.recovery_human_authority_state WHERE singleton FOR UPDATE;
 IF NOT FOUND OR version<0 OR version=9223372036854775807
 OR bound_profile IS DISTINCT FROM(SELECT epoch FROM ONLY public.membership_recovery_profile WHERE singleton) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='human authority state is unavailable';
 END IF;
 IF active IS NOT NULL THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='human authority decision is pending';
 END IF;
 UPDATE ONLY public.recovery_human_authority_state SET revision=version+1 WHERE singleton AND revision=version AND pending_event IS NULL;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='human authority version changed';
 END IF;
 RETURN NULL;
END $write$;
REVOKE ALL ON FUNCTION public.require_recovery_human_authority_write() FROM PUBLIC;
