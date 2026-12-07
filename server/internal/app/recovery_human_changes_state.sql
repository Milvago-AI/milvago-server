CREATE TABLE public.recovery_human_changes_state (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 instance text NOT NULL CHECK(instance ~ '^[0-9a-f]{32}$'),
 profile uuid NOT NULL CHECK(profile<>'00000000-0000-0000-0000-000000000000'::uuid),
 root uuid NOT NULL CHECK(root<>'00000000-0000-0000-0000-000000000000'::uuid),
 revision bigint NOT NULL CHECK(revision>=0),
 sequence bigint NOT NULL CHECK(sequence>0),
 record_hash bytea NOT NULL CHECK(octet_length(record_hash)=32),
 graph_hash bytea NOT NULL CHECK(octet_length(graph_hash)=32),
 record bytea NOT NULL CHECK(octet_length(record) BETWEEN 2 AND 65536),
 CHECK(record_hash=sha256(convert_to('milvago/recovery/hash/v1','UTF8')||decode('00','hex')||record)),
 CHECK(((convert_from(record,'UTF8')::jsonb)->'envelope'->>'instance') IS NOT DISTINCT FROM instance),
 CHECK((((convert_from(record,'UTF8')::jsonb)->>'sequence')::bigint) IS NOT DISTINCT FROM sequence),
 CHECK((((convert_from(record,'UTF8')::jsonb)->'envelope'->>'kind') IN('human_genesis','human_change','revoke_identity')) IS TRUE)
);
ALTER TABLE public.recovery_human_changes_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_human_changes_state FORCE ROW LEVEL SECURITY;
CREATE POLICY changes_owner ON public.recovery_human_changes_state USING(true) WITH CHECK(true);
REVOKE ALL ON public.recovery_human_changes_state FROM PUBLIC;

CREATE TABLE public.recovery_human_membership_generations (
 instance text NOT NULL CHECK(instance ~ '^[0-9a-f]{32}$'),
 generation uuid NOT NULL CHECK(generation<>'00000000-0000-0000-0000-000000000000'::uuid),
 organization uuid NOT NULL CHECK(organization<>'00000000-0000-0000-0000-000000000000'::uuid),
 principal uuid NOT NULL CHECK(principal<>'00000000-0000-0000-0000-000000000000'::uuid),
 first_sequence bigint NOT NULL CHECK(first_sequence>0),
 PRIMARY KEY(instance,generation)
);
ALTER TABLE public.recovery_human_membership_generations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_human_membership_generations FORCE ROW LEVEL SECURITY;
CREATE POLICY changes_owner ON public.recovery_human_membership_generations USING(true) WITH CHECK(true);
REVOKE ALL ON public.recovery_human_membership_generations FROM PUBLIC;

CREATE FUNCTION public.guard_recovery_human_changes_state() RETURNS trigger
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
 WHERE c.singleton AND c.instance=NEW.instance AND c.blocked AND p.singleton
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
REVOKE ALL ON FUNCTION public.guard_recovery_human_changes_state() FROM PUBLIC;
CREATE TRIGGER human_changes_state_guard BEFORE INSERT OR UPDATE OR DELETE ON public.recovery_human_changes_state
 FOR EACH ROW EXECUTE FUNCTION public.guard_recovery_human_changes_state();
CREATE TRIGGER human_changes_state_no_truncate BEFORE TRUNCATE ON public.recovery_human_changes_state
 FOR EACH STATEMENT EXECUTE FUNCTION public.guard_recovery_human_changes_state();
ALTER TABLE public.recovery_human_changes_state ENABLE ALWAYS TRIGGER human_changes_state_guard;
ALTER TABLE public.recovery_human_changes_state ENABLE ALWAYS TRIGGER human_changes_state_no_truncate;
CREATE TRIGGER human_generation_history_guard BEFORE INSERT OR UPDATE OR DELETE ON public.recovery_human_membership_generations
 FOR EACH ROW EXECUTE FUNCTION public.guard_recovery_human_changes_state();
CREATE TRIGGER human_generation_history_no_truncate BEFORE TRUNCATE ON public.recovery_human_membership_generations
 FOR EACH STATEMENT EXECUTE FUNCTION public.guard_recovery_human_changes_state();
ALTER TABLE public.recovery_human_membership_generations ENABLE ALWAYS TRIGGER human_generation_history_guard;
ALTER TABLE public.recovery_human_membership_generations ENABLE ALWAYS TRIGGER human_generation_history_no_truncate;
