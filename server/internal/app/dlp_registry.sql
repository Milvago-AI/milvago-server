CREATE TABLE IF NOT EXISTS public.dlp_registry (
 organization_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
 id uuid NOT NULL,
 occurred_at timestamptz NOT NULL,
 admitted_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
 PRIMARY KEY(organization_id,id)
) PARTITION BY HASH(organization_id,id);
ALTER TABLE public.dlp_registry ADD COLUMN IF NOT EXISTS admitted_xid xid8 NOT NULL DEFAULT '3'::xid8;
ALTER TABLE public.dlp_registry ALTER COLUMN admitted_xid SET DEFAULT pg_current_xact_id();
CREATE TABLE IF NOT EXISTS public.dlp_event_registry (
 organization_id uuid NOT NULL,
 device_id uuid NOT NULL,
 event_id uuid NOT NULL,
 policy_fingerprint bytea NOT NULL CHECK(octet_length(policy_fingerprint)=32),
 decision_id uuid NOT NULL,
 occurred_at timestamptz NOT NULL,
 PRIMARY KEY(organization_id,device_id,event_id,policy_fingerprint),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id,event_id);
DO $parents$
DECLARE name text; n integer; leaf text;
BEGIN
 FOREACH name IN ARRAY ARRAY['dlp_registry','dlp_event_registry'] LOOP
  EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',name);
  EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY',name);
  EXECUTE format('DROP POLICY IF EXISTS tenant ON public.%I',name);
  EXECUTE format('CREATE POLICY tenant ON public.%I USING(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid) WITH CHECK(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid)',name);
  EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC',name);
  FOR n IN 0..15 LOOP
   leaf := name||'_h'||lpad(n::text,2,'0');
   EXECUTE format('CREATE TABLE IF NOT EXISTS public.%I PARTITION OF public.%I FOR VALUES WITH (MODULUS 16, REMAINDER %s)',leaf,name,n);
   EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',leaf);
   EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY',leaf);
   EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC',leaf);
  END LOOP;
 END LOOP;
END $parents$;

CREATE OR REPLACE FUNCTION public.register_dlp_decision() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto AS $register$
DECLARE event_reserved boolean := false;
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (NEW.organization_id,NEW.id,NEW.device_id,NEW.event_id,NEW.policy_fingerprint,NEW.occurred_at)
   IS DISTINCT FROM (OLD.organization_id,OLD.id,OLD.device_id,OLD.event_id,OLD.policy_fingerprint,OLD.occurred_at) THEN
   RAISE EXCEPTION 'DLP decision identity and time are immutable' USING ERRCODE='22023';
  END IF;
  RETURN NEW;
 END IF;
 -- Preserve PostgreSQL's existing NULLS DISTINCT semantics for standalone
 -- decisions. A duplicate event key must not allocate an unused UUID receipt.
 IF NEW.device_id IS NOT NULL AND NEW.event_id IS NOT NULL THEN
  INSERT INTO public.dlp_event_registry(organization_id,device_id,event_id,policy_fingerprint,decision_id,occurred_at)
  VALUES(NEW.organization_id,NEW.device_id,NEW.event_id,decode(NEW.policy_fingerprint,'hex'),NEW.id,NEW.occurred_at) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RETURN NULL; END IF;
  event_reserved := true;
 END IF;
 INSERT INTO public.dlp_registry(organization_id,id,occurred_at,admitted_xid) VALUES(NEW.organization_id,NEW.id,NEW.occurred_at,pg_current_xact_id()) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN
  IF event_reserved THEN
   DELETE FROM public.dlp_event_registry WHERE organization_id=NEW.organization_id AND device_id=NEW.device_id AND event_id=NEW.event_id
    AND policy_fingerprint=decode(NEW.policy_fingerprint,'hex') AND decision_id=NEW.id;
  END IF;
  RETURN NULL;
 END IF;
 RETURN NEW;
END $register$;
REVOKE ALL ON FUNCTION public.register_dlp_decision() FROM PUBLIC;
CREATE OR REPLACE TRIGGER register_dlp_decision BEFORE INSERT OR UPDATE ON public.dlp_decisions
 FOR EACH ROW EXECUTE FUNCTION public.register_dlp_decision();

CREATE OR REPLACE FUNCTION public.retained_dlp_keys(requested_org uuid,requested_device uuid,requested_event uuid)
 RETURNS TABLE(id uuid,occurred_at timestamptz) LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto ROWS 4 AS $keys$
DECLARE receipt record; retained boolean;
BEGIN
 FOR receipt IN SELECT r.decision_id,r.occurred_at FROM public.dlp_event_registry r
  WHERE r.organization_id=requested_org AND r.device_id=requested_device AND r.event_id=requested_event LOOP
  EXECUTE 'SELECT EXISTS(SELECT 1 FROM public.dlp_decisions d WHERE d.organization_id=$1 AND d.id=$2 AND d.occurred_at=$3)'
  INTO retained USING requested_org,receipt.decision_id,receipt.occurred_at;
  IF retained THEN
   id:=receipt.decision_id; occurred_at:=receipt.occurred_at; RETURN NEXT;
  END IF;
 END LOOP;
END;
$keys$;
REVOKE ALL ON FUNCTION public.retained_dlp_keys(uuid,uuid,uuid) FROM PUBLIC;

-- Return the evidence from the point lookup itself. A caller joining back to
-- the partitioned table with a timestamp produced at execution would otherwise
-- still lock every historical leaf before execution-time pruning.
CREATE OR REPLACE FUNCTION public.retained_dlp_decisions(requested_org uuid,requested_device uuid,requested_event uuid)
 RETURNS TABLE(organization_id uuid,id uuid,device_id uuid,event_id uuid,occurred_at timestamptz,expires_at timestamptz,
 policy_fingerprint text,action text,delivery text,decisions jsonb)
 LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto ROWS 4 AS $evidence$
DECLARE receipt record;
BEGIN
 FOR receipt IN SELECT r.decision_id,r.occurred_at FROM public.dlp_event_registry r
  WHERE r.organization_id=requested_org AND r.device_id=requested_device AND r.event_id=requested_event LOOP
  RETURN QUERY EXECUTE 'SELECT d.organization_id,d.id,d.device_id,d.event_id,d.occurred_at,d.expires_at,d.policy_fingerprint,d.action,d.delivery,d.decisions FROM public.dlp_decisions d WHERE d.organization_id=$1 AND d.id=$2 AND d.occurred_at=$3 AND d.device_id=$4 AND d.event_id=$5'
   USING requested_org,receipt.decision_id,receipt.occurred_at,requested_device,requested_event;
 END LOOP;
END;
$evidence$;
REVOKE ALL ON FUNCTION public.retained_dlp_decisions(uuid,uuid,uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.complete_retained_dlp_decisions(requested_org uuid,requested_device uuid,requested_event uuid,event_time timestamptz)
 RETURNS integer LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto AS $completion$
DECLARE receipt record; allowed boolean; changed integer; completed integer:=0;
BEGIN
 EXECUTE 'SELECT EXISTS(SELECT 1 FROM public.shadow_event_metadata e WHERE e.organization_id=$1 AND e.device_id=$2 AND e.id=$3 AND e.occurred_at=$4 AND e.kind=''prompt'' AND e.action=''observed'')'
  INTO allowed USING requested_org,requested_device,requested_event,event_time;
 IF NOT allowed THEN RETURN 0; END IF;
 FOR receipt IN SELECT r.decision_id,r.occurred_at FROM public.dlp_event_registry r
  WHERE r.organization_id=requested_org AND r.device_id=requested_device AND r.event_id=requested_event ORDER BY r.decision_id LOOP
  EXECUTE $update$UPDATE public.dlp_decisions d SET delivery='observed',
   decisions=(SELECT coalesce(jsonb_agg(CASE WHEN item->>'outcome'='prepared' THEN jsonb_set(item,'{outcome}','"observed"'::jsonb) ELSE item END ORDER BY ordinal),'[]'::jsonb)
    FROM jsonb_array_elements(d.decisions) WITH ORDINALITY AS entry(item,ordinal))
   WHERE d.organization_id=$1 AND d.id=$2 AND d.occurred_at=$3 AND d.device_id=$4 AND d.event_id=$5
   AND d.event_occurred_at=$6 AND d.channel='browser' AND d.delivery='prepared'$update$
   USING requested_org,receipt.decision_id,receipt.occurred_at,requested_device,requested_event,event_time;
  GET DIAGNOSTICS changed=ROW_COUNT;
  completed:=completed+changed;
 END LOOP;
 RETURN completed;
END;
$completion$;
REVOKE ALL ON FUNCTION public.complete_retained_dlp_decisions(uuid,uuid,uuid,timestamptz) FROM PUBLIC;
