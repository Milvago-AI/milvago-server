CREATE TABLE IF NOT EXISTS public.identity_erasure_auxiliary_progress (
 organization_id uuid NOT NULL,
 subject_id uuid NOT NULL,
 job_id uuid NOT NULL,
 filter_id uuid NOT NULL,
 cursor_set boolean NOT NULL,
 reports_complete boolean NOT NULL,
 filters_complete boolean NOT NULL,
 updated_at timestamptz NOT NULL CHECK(isfinite(updated_at)),
 PRIMARY KEY(organization_id,subject_id),
 FOREIGN KEY(organization_id,subject_id) REFERENCES public.conversation_erasure_jobs(organization_id,subject_id) ON DELETE CASCADE
);
ALTER TABLE public.identity_erasure_auxiliary_progress ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.identity_erasure_auxiliary_progress FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.identity_erasure_auxiliary_progress;
CREATE POLICY tenant ON public.identity_erasure_auxiliary_progress
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.identity_erasure_auxiliary_progress FROM PUBLIC;

-- The database fence also covers an older serving process during a rolling
-- upgrade. Its existing shared privacy pin orders a save before an erase request.
CREATE OR REPLACE FUNCTION public.fence_erasing_saved_filter_subject() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $fence$
DECLARE actors jsonb; value text;
BEGIN
 IF jsonb_typeof(NEW.filters) IS DISTINCT FROM 'object' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid saved filter criteria';
 END IF;
 actors:=NEW.filters->'actor_id';
 IF actors IS NULL THEN RETURN NEW; END IF;
 IF jsonb_typeof(actors)='string' THEN actors:=jsonb_build_array(actors); END IF;
 IF jsonb_typeof(actors)<>'array' OR jsonb_array_length(actors)>20 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid saved filter identity selection';
 END IF;
 PERFORM public.require_identity_binding_context(NEW.organization_id);
 FOR value IN SELECT jsonb_array_elements_text(actors) LOOP
  IF value~*'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
   IF EXISTS(SELECT 1 FROM public.conversation_erasure_jobs j WHERE j.organization_id=NEW.organization_id AND j.subject_id=value::uuid) THEN
    RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_erasure_pending',MESSAGE='saved filter identity is pending erasure';
   END IF;
  END IF;
 END LOOP;
 RETURN NEW;
END $fence$;
REVOKE ALL ON FUNCTION public.fence_erasing_saved_filter_subject() FROM PUBLIC;
CREATE OR REPLACE TRIGGER identity_erasure_saved_filter_fence BEFORE INSERT OR UPDATE OF filters,organization_id ON public.shadow_saved_filters
 FOR EACH ROW EXECUTE FUNCTION public.fence_erasing_saved_filter_subject();
