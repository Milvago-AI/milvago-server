-- A permit is visible only inside its owner's application transaction. The
-- deferred constraint rejects every commit which leaves a permit behind.
CREATE TABLE public.recovery_human_authority_application (
 instance text PRIMARY KEY CHECK(instance ~ '^[0-9a-f]{32}$'),
 boot text NOT NULL CHECK(boot ~ '^[0-9a-f]{32}$') CHECK(boot<>repeat('0',32)),
 event_id text NOT NULL CHECK(event_id ~ '^[0-9a-f]{32}$'),
 sequence bigint NOT NULL CHECK(sequence>0),
 record_hash bytea NOT NULL CHECK(octet_length(record_hash)=32),
 transaction_id xid8 NOT NULL CHECK(transaction_id<>'0'::xid8)
);
ALTER TABLE public.recovery_human_authority_application ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_human_authority_application FORCE ROW LEVEL SECURITY;
CREATE POLICY application_owner ON public.recovery_human_authority_application USING(true) WITH CHECK(true);
REVOKE ALL ON public.recovery_human_authority_application FROM PUBLIC;

CREATE FUNCTION public.guard_recovery_human_application() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $application$
BEGIN
 IF TG_OP NOT IN('INSERT','DELETE') OR TG_TABLE_SCHEMA<>'public'
 OR TG_TABLE_NAME<>'recovery_human_authority_application' OR current_user<>session_user THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='human application permit cannot be delegated or rewritten';
 END IF;
 IF TG_OP='DELETE' THEN
  IF OLD.transaction_id<>pg_current_xact_id() THEN
   RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='human application belongs to another transaction';
  END IF;
  RETURN OLD;
 END IF;
 IF NEW.instance IS DISTINCT FROM nullif(current_setting('milvago.recovery_instance',true),'')
 OR NEW.transaction_id IS DISTINCT FROM pg_current_xact_id()
 OR NOT EXISTS(SELECT 1 FROM ONLY public.recovery_human_authority_state s
  JOIN ONLY public.recovery_journal_intents i ON i.instance=s.instance AND i.event_id=s.pending_event
  JOIN ONLY public.recovery_journal_checkpoint c ON c.instance=s.instance AND c.singleton
  WHERE s.singleton AND s.instance=NEW.instance AND s.pending_event=NEW.event_id
  AND s.pending_hash=sha256(i.envelope) AND s.pending_revision=s.revision
  AND c.boot=NEW.boot AND (c.blocked OR s.pending_boot=c.boot) AND c.pending_erasure_hash IS NULL
  AND i.sequence=NEW.sequence AND i.record_hash=NEW.record_hash AND i.record IS NOT NULL
  AND c.sequence+1=NEW.sequence AND (convert_from(i.record,'UTF8')::jsonb->>'previous')=encode(c.record_hash,'hex')
  AND NOT EXISTS(SELECT 1 FROM public.recovery_human_authority_outcomes o WHERE o.instance=s.instance AND o.event_id=s.pending_event)
  AND NOT EXISTS(SELECT 1 FROM public.recovery_journal_profile_rejections r WHERE r.instance=s.instance AND r.event_id=s.pending_event)) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='human application permit lacks its exact accepted pending decision';
 END IF;
 RETURN NEW;
END $application$;
REVOKE ALL ON FUNCTION public.guard_recovery_human_application() FROM PUBLIC;
CREATE TRIGGER human_application_guard BEFORE INSERT OR UPDATE OR DELETE ON public.recovery_human_authority_application
 FOR EACH ROW EXECUTE FUNCTION public.guard_recovery_human_application();
CREATE TRIGGER human_application_no_truncate BEFORE TRUNCATE ON public.recovery_human_authority_application
 FOR EACH STATEMENT EXECUTE FUNCTION public.guard_recovery_human_application();
ALTER TABLE public.recovery_human_authority_application ENABLE ALWAYS TRIGGER human_application_guard;
ALTER TABLE public.recovery_human_authority_application ENABLE ALWAYS TRIGGER human_application_no_truncate;

CREATE FUNCTION public.finish_recovery_human_application() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $finished$
BEGIN
 IF EXISTS(SELECT 1 FROM ONLY public.recovery_human_authority_application WHERE instance=NEW.instance) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='human application permit must be consumed in its creating transaction';
 END IF;
 RETURN NULL;
END $finished$;
REVOKE ALL ON FUNCTION public.finish_recovery_human_application() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER human_application_must_finish AFTER INSERT ON public.recovery_human_authority_application
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.finish_recovery_human_application();
ALTER TABLE public.recovery_human_authority_application ENABLE ALWAYS TRIGGER human_application_must_finish;

ALTER TABLE public.recovery_human_authority_outcomes DROP CONSTRAINT recovery_human_authority_outcomes_outcome_check;
ALTER TABLE public.recovery_human_authority_outcomes ADD CONSTRAINT recovery_human_authority_outcomes_outcome_check CHECK(outcome IN('rejected','applied'));


CREATE OR REPLACE FUNCTION public.guard_recovery_human_authority_state() RETURNS trigger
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
 ELSIF (NEW.revision=OLD.revision OR NEW.revision=CASE WHEN OLD.revision<9223372036854775807 THEN OLD.revision+1 ELSE -1 END) AND NEW.pending_event IS NULL AND NEW.pending_hash IS NULL
  AND NEW.pending_revision IS NULL AND NEW.pending_boot IS NULL
  AND EXISTS(SELECT 1 FROM ONLY public.recovery_human_authority_outcomes
   WHERE instance=OLD.instance AND event_id=OLD.pending_event AND profile=OLD.profile
   AND boot=OLD.pending_boot AND revision=OLD.revision AND envelope_hash=OLD.pending_hash AND outcome=CASE WHEN NEW.revision=OLD.revision THEN 'rejected' ELSE 'applied' END) THEN
  RETURN NEW;
 END IF;
 RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='invalid human authority transition';
END $state$;

CREATE OR REPLACE FUNCTION public.guard_recovery_human_authority_outcome() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $outcome$
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='human authority outcome is immutable';
 END IF;
 IF NEW.outcome='applied' THEN
  IF current_user<>session_user OR NOT EXISTS(
   SELECT 1 FROM ONLY public.recovery_human_authority_application a
   JOIN ONLY public.recovery_human_authority_state s ON s.instance=a.instance AND s.pending_event=a.event_id AND s.singleton
   JOIN ONLY public.recovery_journal_intents i ON i.instance=a.instance AND i.event_id=a.event_id
   JOIN ONLY public.recovery_journal_checkpoint c ON c.instance=a.instance AND c.boot=a.boot AND c.singleton
   JOIN ONLY public.recovery_human_changes_state h ON h.instance=a.instance AND h.singleton
   WHERE a.instance=NEW.instance AND a.event_id=NEW.event_id AND a.transaction_id=pg_current_xact_id()
   AND s.profile=NEW.profile AND s.pending_boot=NEW.boot AND s.revision=NEW.revision AND s.pending_revision=s.revision
   AND s.pending_hash=NEW.envelope_hash AND sha256(i.envelope)=NEW.envelope_hash
   AND a.record_hash=NEW.evidence_hash AND i.record_hash=a.record_hash AND i.sequence=a.sequence
   AND c.sequence=a.sequence AND c.record_hash=a.record_hash AND c.pending_erasure_hash IS NULL
   AND h.profile=NEW.profile AND h.sequence=a.sequence AND h.record_hash=a.record_hash) THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='human application outcome lacks its committed-state candidate';
  END IF;
  RETURN NEW;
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

CREATE OR REPLACE FUNCTION public.require_recovery_human_authority_write() RETURNS trigger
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
  IF session_user=current_user AND EXISTS(
   SELECT 1 FROM ONLY public.recovery_human_authority_application a
   JOIN ONLY public.recovery_journal_checkpoint c ON c.instance=a.instance AND c.boot=a.boot AND c.singleton
   JOIN ONLY public.recovery_human_authority_state s ON s.instance=a.instance AND s.singleton
   WHERE a.instance=nullif(current_setting('milvago.recovery_instance',true),'') AND a.event_id=active
   AND a.transaction_id=pg_current_xact_id() AND a.sequence=c.sequence+1
   AND s.pending_event=a.event_id AND s.pending_revision=version AND s.revision=version
   AND (c.blocked OR s.pending_boot=c.boot) AND c.pending_erasure_hash IS NULL) THEN
   RETURN NULL;
  END IF;
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='human authority decision is pending';
 END IF;
 UPDATE ONLY public.recovery_human_authority_state SET revision=version+1 WHERE singleton AND revision=version AND pending_event IS NULL;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='human authority version changed';
 END IF;
 RETURN NULL;
END $write$;

CREATE OR REPLACE FUNCTION public.guard_recovery_human_changes_state() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $changes$
DECLARE current_sequence bigint; current_hash bytea; bound_profile uuid; j jsonb; kind text;
BEGIN
 IF TG_OP NOT IN('INSERT','UPDATE') OR TG_TABLE_SCHEMA<>'public'
 OR TG_TABLE_NAME NOT IN('recovery_human_changes_state','recovery_human_membership_generations')
 OR current_user<>session_user THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='human change state cannot be removed or delegated';
 END IF;
 IF TG_TABLE_NAME='recovery_human_membership_generations' AND TG_OP<>'INSERT' THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='membership generation history is immutable';
 END IF;
 IF NEW.instance IS DISTINCT FROM nullif(current_setting('milvago.recovery_instance',true),'') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='human change instance scope is unavailable';
 END IF;
 SELECT c.sequence,c.record_hash,p.epoch INTO current_sequence,current_hash,bound_profile
 FROM ONLY public.recovery_journal_checkpoint c CROSS JOIN ONLY public.membership_recovery_profile p
 WHERE c.singleton AND c.instance=NEW.instance AND (c.blocked OR EXISTS(SELECT 1 FROM ONLY public.recovery_human_authority_application a
  WHERE a.instance=c.instance AND a.boot=c.boot AND a.sequence=c.sequence+1 AND a.transaction_id=pg_current_xact_id())) AND p.singleton
 AND EXISTS(SELECT 1 FROM ONLY public.recovery_human_genesis_binding g WHERE g.instance=c.instance AND g.epoch=p.epoch AND g.sequence<=c.sequence);
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='human change recovery scope is unavailable';
 END IF;
 IF TG_TABLE_NAME='recovery_human_membership_generations' THEN
  IF NEW.first_sequence=current_sequence THEN
   IF EXISTS(SELECT 1 FROM ONLY public.recovery_human_changes_state WHERE singleton)
   OR NOT EXISTS(SELECT 1 FROM ONLY public.recovery_human_genesis_binding WHERE instance=NEW.instance AND sequence=current_sequence AND record_hash=current_hash) THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='initial generation history requires the exact applied genesis';
   END IF;
  ELSIF NEW.first_sequence=current_sequence+1 THEN
   IF NOT EXISTS(SELECT 1 FROM ONLY public.recovery_human_changes_state WHERE singleton AND instance=NEW.instance AND profile=bound_profile AND sequence<=current_sequence) THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='generation history requires its active human state';
   END IF;
  ELSE
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='generation history position is invalid';
  END IF;
  RETURN NEW;
 END IF;
 IF NEW.record IS NULL OR octet_length(NEW.record) NOT BETWEEN 2 AND 65536
 OR NEW.record_hash IS NULL OR octet_length(NEW.record_hash)<>32
 OR NEW.graph_hash IS NULL OR octet_length(NEW.graph_hash)<>32
 OR NEW.revision IS NULL OR NEW.revision<0 OR NEW.sequence IS NULL OR NEW.sequence<1 THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='human change state is outside its structural bounds';
 END IF;
 j:=convert_from(NEW.record,'UTF8')::jsonb; kind:=j->'envelope'->>'kind';
 IF NEW.profile IS DISTINCT FROM bound_profile THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='human change profile differs from its applied binding';
 END IF;
 IF TG_OP='INSERT' THEN
  IF kind IS DISTINCT FROM 'human_genesis' OR NEW.revision<>0 OR NEW.sequence<>current_sequence OR NEW.record_hash<>current_hash
  OR NOT EXISTS(SELECT 1 FROM ONLY public.recovery_human_genesis_binding WHERE instance=NEW.instance AND epoch=NEW.profile AND sequence=NEW.sequence AND record_hash=NEW.record_hash) THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='human change state must begin at the exact applied genesis';
  END IF;
 ELSE
  IF NEW.singleton IS DISTINCT FROM OLD.singleton OR NEW.instance IS DISTINCT FROM OLD.instance
  OR NEW.profile IS DISTINCT FROM OLD.profile OR NEW.root IS DISTINCT FROM OLD.root THEN
   RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='human change authority scope is immutable';
  END IF;
  IF OLD.revision=9223372036854775807 OR NEW.revision IS DISTINCT FROM OLD.revision+1
  OR (kind IN('human_change','revoke_identity')) IS NOT TRUE OR OLD.sequence>current_sequence
  OR (OLD.sequence=current_sequence AND OLD.record_hash<>current_hash)
  OR NEW.sequence IS DISTINCT FROM current_sequence+1 OR (j->>'previous') IS DISTINCT FROM encode(current_hash,'hex') THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='human change logical position is not contiguous';
  END IF;
 END IF;
 RETURN NEW;
END $changes$;
