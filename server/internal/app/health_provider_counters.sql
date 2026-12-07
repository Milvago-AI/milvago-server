-- Only bounded, normalized counters may enter the incremental serving model.
-- This function has no table authority and is not callable by either service role.
CREATE OR REPLACE FUNCTION public.health_provider_counters(payload jsonb)
RETURNS TABLE(provider text,revision bigint,navigations bigint,network bigint,dom bigint,responses bigint)
LANGUAGE plpgsql IMMUTABLE STRICT SECURITY INVOKER PARALLEL SAFE
SET search_path=pg_catalog,pg_temp ROWS 128 AS $counters$
DECLARE entries jsonb; item jsonb; value jsonb; field text; revision_value jsonb;
BEGIN
 IF octet_length(payload::text)>1048576 OR jsonb_typeof(payload)<>'object' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid retained health counter payload';
 END IF;
 entries:=coalesce(nullif(payload->'providers','null'::jsonb),'[]'::jsonb);
 IF jsonb_typeof(entries)<>'array' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid retained health provider array';
 END IF;
 IF jsonb_array_length(entries)>128 THEN
  RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='retained health provider array exceeds its bound';
 END IF;
 revision_value:=coalesce(nullif(payload->'catalog_revision','null'::jsonb),'0'::jsonb);
 IF (CASE WHEN jsonb_typeof(revision_value)='number' AND revision_value::text ~ '^[0-9]{1,19}$'
 THEN revision_value::text::numeric>9223372036854775807 ELSE true END) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid retained health catalog revision';
 END IF;
 FOR item IN SELECT c FROM jsonb_array_elements(entries) c LOOP
  IF jsonb_typeof(item)<>'object' OR jsonb_typeof(item->'provider') IS DISTINCT FROM 'string'
   OR (item->>'provider') !~ '^[a-z0-9][a-z0-9._-]{0,63}$' THEN
   RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid retained health provider';
  END IF;
  FOREACH field IN ARRAY ARRAY['navigations','prompts_network','prompts_dom','responses_dom','candidates'] LOOP
   value:=coalesce(nullif(item->field,'null'::jsonb),'0'::jsonb);
   IF (CASE WHEN jsonb_typeof(value)='number' AND value::text ~ '^[0-9]{1,7}$'
    THEN value::text::numeric>1000000 ELSE true END) THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid retained health counter';
   END IF;
  END LOOP;
 END LOOP;
 IF (SELECT count(DISTINCT c->>'provider') FROM jsonb_array_elements(entries) c)<>jsonb_array_length(entries) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='duplicate retained health provider';
 END IF;
 RETURN QUERY SELECT c->>'provider',revision_value::text::bigint,
  coalesce((c->>'navigations')::bigint,0),coalesce((c->>'prompts_network')::bigint,0),
  coalesce((c->>'prompts_dom')::bigint,0),coalesce((c->>'responses_dom')::bigint,0)
 FROM jsonb_array_elements(entries) c ORDER BY c->>'provider';
END $counters$;
REVOKE ALL ON FUNCTION public.health_provider_counters(jsonb) FROM PUBLIC;
