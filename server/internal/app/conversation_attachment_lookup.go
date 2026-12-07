package app

import "strings"

// Defer planning the retained-history lookup until a metadata-only prompt really
// needs it. Inlining it into each page branch multiplies partition planning even
// when every selected message carries text. STABLE preserves the caller snapshot;
// invoker rights and the metadata view preserve its existing retention and RLS.
func conversationPageAttachmentOnly(alias string) string {
	a := alias + "."
	return `(CASE WHEN ` + a + `kind='prompt' AND ` + a + `characters=0 AND ` + a + `correlation_id<>'' THEN public.milvago_conversation_attachment_only(` + a + `organization_id,` + a + `device_id,` + a + `correlation_id,` + a + `source,` + a + `tool,` + a + `provider) ELSE false END)`
}

func conversationAttachmentLookupStorage() string {
	// Build from this edition's existing predicate so its correlation scope and
	// legacy collation/oversized-value behavior cannot drift between the paths.
	// PL/pgSQL shares the call's collation across text parameters. Default the
	// derived inputs so each compared metadata column retains its own collation.
	predicate := strings.ReplaceAll(attachmentOnly("e"), "FROM shadow_event_metadata b", "FROM public.conversation_eligible_metadata b")
	return `CREATE OR REPLACE FUNCTION public.milvago_conversation_attachment_only(
 tenant uuid,p_device uuid,p_correlation text,p_source text,p_tool text,p_provider text)
 RETURNS boolean LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER
 SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $function$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RETURN false;
 END IF;
 RETURN (SELECT ` + predicate + ` FROM (SELECT tenant AS organization_id,p_device AS device_id,
 p_correlation COLLATE "default" AS correlation_id,p_source COLLATE "default" AS source,
 p_tool COLLATE "default" AS tool,p_provider COLLATE "default" AS provider,
 'prompt'::text AS kind,0::integer AS characters) e);
END $function$;
REVOKE ALL ON FUNCTION public.milvago_conversation_attachment_only(uuid,uuid,text,text,text,text) FROM PUBLIC;`
}
