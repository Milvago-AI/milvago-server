CREATE TABLE IF NOT EXISTS public.discovery_observation_receipts (
 organization_id uuid NOT NULL, device_id uuid NOT NULL,
 scope text NOT NULL CHECK(octet_length(scope) BETWEEN 1 AND 160),
 sequence bigint NOT NULL CHECK(sequence>0), page integer NOT NULL,
 pages integer NOT NULL CHECK(pages BETWEEN 1 AND 256),
 id uuid NOT NULL, occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 fingerprint bytea NOT NULL CHECK(octet_length(fingerprint)=32),
 admitted_xid xid8 NOT NULL,
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 PRIMARY KEY(organization_id,device_id,scope,sequence,page),
 CHECK(page>=0 AND page<pages),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS discovery_observation_receipts_expiry
 ON public.discovery_observation_receipts(organization_id,expires_at,device_id,scope,sequence,page);
CREATE TABLE IF NOT EXISTS public.discovery_observations (
 organization_id uuid NOT NULL, device_id uuid NOT NULL, id uuid NOT NULL,
 scope text NOT NULL CHECK(octet_length(scope) BETWEEN 1 AND 160),
 sequence bigint NOT NULL CHECK(sequence>0), page integer NOT NULL,
 pages integer NOT NULL CHECK(pages BETWEEN 1 AND 256),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 admitted_xid xid8 NOT NULL,
 metadata jsonb NOT NULL CHECK(jsonb_typeof(metadata)='object'),
 private_ciphertext text NOT NULL CHECK(octet_length(private_ciphertext)<=196608),
 private_until timestamptz NOT NULL CHECK(isfinite(private_until)),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 subject_id uuid,
 PRIMARY KEY(organization_id,device_id,id,occurred_at),
 CHECK(page>=0 AND page<pages AND private_until<=expires_at AND (subject_id IS NULL OR private_ciphertext<>'')),
 FOREIGN KEY(organization_id,device_id,scope,sequence,page)
 REFERENCES public.discovery_observation_receipts(organization_id,device_id,scope,sequence,page) ON DELETE CASCADE,
 FOREIGN KEY(organization_id,subject_id) REFERENCES public.collaborators(organization_id,id) ON DELETE RESTRICT
) PARTITION BY RANGE(occurred_at);
CREATE INDEX IF NOT EXISTS discovery_observations_time
 ON public.discovery_observations(organization_id,occurred_at,id,device_id);
CREATE INDEX IF NOT EXISTS discovery_observations_receipt
 ON public.discovery_observations(organization_id,device_id,scope,sequence,page,occurred_at);
CREATE INDEX IF NOT EXISTS discovery_observations_private_expiry
 ON public.discovery_observations(organization_id,private_until,occurred_at,id,device_id)
 WHERE private_ciphertext<>'';
CREATE INDEX IF NOT EXISTS discovery_observations_subject
 ON public.discovery_observations(organization_id,subject_id,occurred_at,id,device_id) WHERE subject_id IS NOT NULL;
DO $policies$
DECLARE name text;
BEGIN
 FOREACH name IN ARRAY ARRAY['discovery_observation_receipts','discovery_observations'] LOOP
  EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',name);
  EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY',name);
  EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC',name);
  EXECUTE format('DROP POLICY IF EXISTS tenant ON public.%I',name);
  EXECUTE format('CREATE POLICY tenant ON public.%I USING(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid) WITH CHECK(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid)',name);
 END LOOP;
 FOR n IN 0..15 LOOP
  name:='discovery_observation_receipts_h'||lpad(n::text,2,'0');
  EXECUTE format('CREATE TABLE IF NOT EXISTS milvago_storage.%I PARTITION OF public.discovery_observation_receipts FOR VALUES WITH(MODULUS 16,REMAINDER %s)',name,n);
  EXECUTE format('ALTER TABLE milvago_storage.%I ENABLE ROW LEVEL SECURITY',name);
  EXECUTE format('ALTER TABLE milvago_storage.%I FORCE ROW LEVEL SECURITY',name);
  EXECUTE format('REVOKE ALL ON milvago_storage.%I FROM PUBLIC',name);
 END LOOP;
END $policies$;

CREATE TABLE IF NOT EXISTS public.discovery_observation_coverage (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations(id) ON DELETE CASCADE,
 covered_from timestamptz NOT NULL CHECK(isfinite(covered_from))
);
ALTER TABLE public.discovery_observation_coverage ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.discovery_observation_coverage FORCE ROW LEVEL SECURITY;
REVOKE ALL ON public.discovery_observation_coverage FROM PUBLIC;
DROP POLICY IF EXISTS tenant ON public.discovery_observation_coverage;
CREATE POLICY tenant ON public.discovery_observation_coverage
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);

CREATE OR REPLACE FUNCTION public.start_discovery_observation_coverage() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off AS $coverage$
DECLARE previous text:=current_setting('milvago.organization_id',true);
BEGIN
 PERFORM set_config('milvago.organization_id',NEW.id::text,true);
 INSERT INTO public.discovery_observation_coverage VALUES(NEW.id,clock_timestamp()) ON CONFLICT DO NOTHING;
 PERFORM set_config('milvago.organization_id',coalesce(previous,''),true);
 RETURN NEW;
END $coverage$;
REVOKE ALL ON FUNCTION public.start_discovery_observation_coverage() FROM PUBLIC;
CREATE OR REPLACE TRIGGER start_discovery_observation_coverage AFTER INSERT ON public.organizations
 FOR EACH ROW EXECUTE FUNCTION public.start_discovery_observation_coverage();

CREATE OR REPLACE FUNCTION public.discovery_observations_covered_from(p_org uuid) RETURNS timestamptz
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off AS $covered$
DECLARE result timestamptz;
BEGIN
 IF p_org IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='discovery coverage scope mismatch';
 END IF;
 SELECT covered_from INTO result FROM public.discovery_observation_coverage WHERE organization_id=p_org;
 IF result IS NULL OR NOT isfinite(result) THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_partition_ready',MESSAGE='discovery coverage is unavailable';
 END IF;
 RETURN result;
END $covered$;
REVOKE ALL ON FUNCTION public.discovery_observations_covered_from(uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.record_discovery_observation(
 p_org uuid,p_device uuid,p_id uuid,p_scope text,p_sequence bigint,p_page integer,p_pages integer,
 p_at timestamptz,p_fingerprint bytea,p_metadata jsonb,p_private text,p_private_until timestamptz)
RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone=UTC AS $record$
DECLARE tenant uuid; days integer; expiry timestamptz; old public.discovery_observation_receipts%ROWTYPE;
 subject uuid; erased boolean:=false; identity_allowed boolean:=true; body text;
BEGIN
 tenant:=nullif(current_setting('milvago.organization_id',true),'')::uuid;
 IF p_org IS DISTINCT FROM tenant THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='discovery observation scope mismatch';
 END IF;
 PERFORM public.discovery_observations_covered_from(p_org);
 IF octet_length(p_scope) NOT BETWEEN 1 AND 160 OR p_sequence<=0 OR p_pages NOT BETWEEN 1 AND 256
  OR p_page<0 OR p_page>=p_pages OR NOT isfinite(p_at) OR octet_length(p_fingerprint)<>32
  OR NOT isfinite(p_private_until) OR p_private_until<=p_at
  OR octet_length(p_private)>196608 OR p_private!~'^(v|mv3[.])[1-9][0-9]*[.][A-Za-z0-9+/]+={0,2}$'
  OR jsonb_typeof(p_metadata) IS DISTINCT FROM 'object' OR octet_length(p_metadata::text)>1048576
  OR p_metadata->>'scope' IS DISTINCT FROM p_scope OR p_metadata->>'sequence' IS DISTINCT FROM p_sequence::text
  OR p_metadata->>'page' IS DISTINCT FROM p_page::text OR p_metadata->>'pages' IS DISTINCT FROM p_pages::text THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid discovery observation';
 END IF;
 SELECT retention_days INTO STRICT days FROM public.settings WHERE organization_id=p_org FOR SHARE;
 expiry:=p_at+make_interval(days=>days);
 IF p_private_until>expiry OR p_private_until>p_at+interval '1095 days' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid discovery observation expiry';
 END IF;
 INSERT INTO public.discovery_observation_receipts(organization_id,device_id,scope,sequence,page,pages,id,occurred_at,fingerprint,admitted_xid,expires_at)
 VALUES(p_org,p_device,p_scope,p_sequence,p_page,p_pages,p_id,p_at,p_fingerprint,pg_current_xact_id(),p_at+interval '1096 days')
 ON CONFLICT(organization_id,device_id,scope,sequence,page) DO NOTHING;
 IF NOT FOUND THEN
  SELECT * INTO STRICT old FROM public.discovery_observation_receipts
  WHERE organization_id=p_org AND device_id=p_device AND scope=p_scope AND sequence=p_sequence AND page=p_page FOR SHARE;
  IF (old.id,old.occurred_at,old.pages,old.fingerprint) IS DISTINCT FROM (p_id,p_at,p_pages,p_fingerprint) THEN
   RAISE EXCEPTION USING ERRCODE='22023',CONSTRAINT='milvago_discovery_observation_conflict',MESSAGE='discovery observation identity changed';
  END IF;
  RETURN false;
 END IF;
 IF expiry<=statement_timestamp() THEN RETURN false; END IF;
 -- Resolve once at admission, before a shared machine's association can change.
 -- The native caller holds the same privacy and device locks to commit.
 IF to_regprocedure('public.resolve_identity_binding(uuid,uuid,timestamptz)') IS NOT NULL THEN
  SELECT b.collaborator,b.erased,b.identity_allowed INTO STRICT subject,erased,identity_allowed
  FROM public.resolve_identity_binding(p_org,p_device,p_at) b;
 ELSE
  SELECT d.collaborator_id INTO subject FROM public.device_collaborators d
  WHERE d.organization_id=p_org AND d.device_id=p_device AND d.bound_at<=p_at
  AND d.expires_at>p_at AND d.expires_at>statement_timestamp();
 END IF;
 IF erased THEN RETURN false; END IF;
 body:=CASE WHEN identity_allowed AND p_private_until>statement_timestamp() THEN p_private ELSE '' END;
 INSERT INTO public.discovery_observations(organization_id,device_id,id,scope,sequence,page,pages,occurred_at,admitted_xid,metadata,private_ciphertext,private_until,expires_at,subject_id)
 VALUES(p_org,p_device,p_id,p_scope,p_sequence,p_page,p_pages,p_at,pg_current_xact_id(),p_metadata,
  body,p_private_until,expiry,CASE WHEN body<>'' THEN subject END);
 RETURN true;
END $record$;
REVOKE ALL ON FUNCTION public.record_discovery_observation(uuid,uuid,uuid,text,bigint,integer,integer,timestamptz,bytea,jsonb,text,timestamptz) FROM PUBLIC;

-- A missing day must fail even under the owner's SECURITY DEFINER writer.
CREATE TABLE IF NOT EXISTS milvago_storage.discovery_observations_overflow
 PARTITION OF public.discovery_observations DEFAULT;
ALTER TABLE milvago_storage.discovery_observations_overflow ENABLE ROW LEVEL SECURITY;
ALTER TABLE milvago_storage.discovery_observations_overflow FORCE ROW LEVEL SECURITY;
REVOKE ALL ON milvago_storage.discovery_observations_overflow FROM PUBLIC;
CREATE OR REPLACE FUNCTION public.reject_discovery_observation_overflow() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $reject$
BEGIN
 RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_partition_ready',MESSAGE='discovery observation day is not prepared';
END $reject$;
REVOKE ALL ON FUNCTION public.reject_discovery_observation_overflow() FROM PUBLIC;
CREATE OR REPLACE TRIGGER reject_discovery_observation_overflow
 BEFORE INSERT ON milvago_storage.discovery_observations_overflow
 FOR EACH ROW EXECUTE FUNCTION public.reject_discovery_observation_overflow();

-- Existing scan hashes are not evidence that their original body was retained.
-- Fence every newly acknowledged page while leaving unchanged legacy pages alone.
CREATE OR REPLACE FUNCTION public.require_discovery_observation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off AS $fence$
DECLARE page_key text; page_hash text; unchanged boolean;
BEGIN
 IF jsonb_typeof(NEW.page_hashes) IS DISTINCT FROM 'object' OR octet_length(NEW.page_hashes::text)>32768 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid discovery page receipts';
 END IF;
 FOR page_key,page_hash IN SELECT key,value FROM jsonb_each_text(NEW.page_hashes) LOOP
  unchanged:=false;
  IF TG_OP='UPDATE' THEN
   unchanged:=(OLD.organization_id,OLD.device_id,OLD.scope,OLD.sequence,OLD.pages,OLD.observed_at,OLD.complete)
    IS NOT DISTINCT FROM (NEW.organization_id,NEW.device_id,NEW.scope,NEW.sequence,NEW.pages,NEW.observed_at,NEW.complete)
    AND OLD.page_hashes->>page_key IS NOT DISTINCT FROM page_hash;
  END IF;
  IF unchanged THEN CONTINUE; END IF;
  IF page_key!~'^(0|[1-9][0-9]{0,2})$' OR page_hash!~'^[0-9a-f]{64}$' THEN
   RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid discovery page receipt';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM public.discovery_observation_receipts r
   WHERE r.organization_id=NEW.organization_id AND r.device_id=NEW.device_id AND r.scope=NEW.scope
   AND r.sequence=NEW.sequence AND r.page=page_key::integer AND r.pages=NEW.pages
   AND r.occurred_at=NEW.observed_at AND r.fingerprint=decode(page_hash,'hex')) THEN
   RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_discovery_observation_required',MESSAGE='discovery page requires its durable observation';
  END IF;
 END LOOP;
 RETURN NEW;
END $fence$;
REVOKE ALL ON FUNCTION public.require_discovery_observation() FROM PUBLIC;
DROP TRIGGER IF EXISTS require_discovery_observation ON public.discovery_scans;
CREATE CONSTRAINT TRIGGER require_discovery_observation AFTER INSERT OR UPDATE ON public.discovery_scans
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.require_discovery_observation();

-- The scan fence above waits for older writers. Their latest accepted report
-- bounds the old source, including clocks ahead of the migration clock.
-- Never recreate an alleged history from an old page hash.
DO $initial_coverage$
DECLARE org uuid; previous text:=current_setting('milvago.organization_id',true);
BEGIN
 FOR org IN SELECT id FROM public.organizations LOOP
  PERFORM set_config('milvago.organization_id',org::text,true);
  IF NOT EXISTS(SELECT 1 FROM public.discovery_observation_coverage WHERE organization_id=org) THEN
   INSERT INTO public.discovery_observation_coverage(organization_id,covered_from)
   SELECT org,greatest(clock_timestamp(),max(observed_at))+interval '60 seconds 1 microsecond'
   FROM public.discovery_scans WHERE organization_id=org;
  END IF;
 END LOOP;
 PERFORM set_config('milvago.organization_id',coalesce(previous,''),true);
END $initial_coverage$;

CREATE OR REPLACE FUNCTION public.purge_discovery_observations(p_org uuid,p_business_before timestamptz,p_private_before timestamptz,p_private boolean)
RETURNS bigint LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone=UTC AS $purge$
DECLARE affected bigint; days integer;
BEGIN
 IF p_org IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='discovery purge scope mismatch';
 END IF;
 SELECT retention_days INTO STRICT days FROM public.settings WHERE organization_id=p_org FOR SHARE;
 IF NOT isfinite(p_business_before) OR NOT isfinite(p_private_before)
 OR p_business_before>statement_timestamp()-days*interval '24 hours'
 OR p_private_before>statement_timestamp()-interval '7 days' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid discovery purge horizon';
 END IF;
 IF p_private THEN
  WITH due AS MATERIALIZED(SELECT occurred_at,id,device_id FROM public.discovery_observations
   WHERE organization_id=p_org AND private_ciphertext<>''
   AND (private_until<=statement_timestamp() OR occurred_at<p_private_before)
   ORDER BY occurred_at,id,device_id LIMIT 5000 FOR UPDATE SKIP LOCKED)
  UPDATE public.discovery_observations d SET private_ciphertext='',subject_id=NULL FROM due b
   WHERE d.organization_id=p_org AND d.occurred_at=b.occurred_at AND d.id=b.id AND d.device_id=b.device_id
   AND d.occurred_at>=(SELECT min(occurred_at) FROM due) AND d.occurred_at<=(SELECT max(occurred_at) FROM due);
 ELSE
  WITH due AS MATERIALIZED(SELECT occurred_at,id,device_id FROM public.discovery_observations
   WHERE organization_id=p_org AND (expires_at<=statement_timestamp() OR occurred_at<p_business_before)
   ORDER BY occurred_at,id,device_id LIMIT 5000 FOR UPDATE SKIP LOCKED)
  DELETE FROM public.discovery_observations d USING due b
   WHERE d.organization_id=p_org AND d.occurred_at=b.occurred_at AND d.id=b.id AND d.device_id=b.device_id
   AND d.occurred_at>=(SELECT min(occurred_at) FROM due) AND d.occurred_at<=(SELECT max(occurred_at) FROM due);
 END IF;
 GET DIAGNOSTICS affected=ROW_COUNT;
 RETURN affected;
END $purge$;
REVOKE ALL ON FUNCTION public.purge_discovery_observations(uuid,timestamptz,timestamptz,boolean) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.erase_discovery_subject_observations(p_org uuid,p_subject uuid,p_maximum integer)
RETURNS bigint LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off AS $erase$
DECLARE affected bigint;
BEGIN
 IF p_org IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='discovery erasure scope mismatch';
 END IF;
 IF p_maximum NOT BETWEEN 1 AND 5000 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid discovery erasure batch';
 END IF;
 WITH due AS MATERIALIZED(SELECT occurred_at,id,device_id FROM public.discovery_observations
  WHERE organization_id=p_org AND subject_id=p_subject ORDER BY occurred_at,id,device_id LIMIT p_maximum FOR UPDATE)
 DELETE FROM public.discovery_observations d USING due b
 WHERE d.organization_id=p_org AND d.subject_id=p_subject AND d.occurred_at=b.occurred_at AND d.id=b.id AND d.device_id=b.device_id
 AND d.occurred_at>=(SELECT min(occurred_at) FROM due) AND d.occurred_at<=(SELECT max(occurred_at) FROM due);
 GET DIAGNOSTICS affected=ROW_COUNT;
 RETURN affected;
END $erase$;
REVOKE ALL ON FUNCTION public.erase_discovery_subject_observations(uuid,uuid,integer) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.discovery_subject_observations_pending(p_org uuid,p_subject uuid)
RETURNS boolean LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off AS $pending$
BEGIN
 IF p_org IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='discovery erasure scope mismatch';
 END IF;
 RETURN EXISTS(SELECT 1 FROM public.discovery_observations WHERE organization_id=p_org AND subject_id=p_subject);
END $pending$;
REVOKE ALL ON FUNCTION public.discovery_subject_observations_pending(uuid,uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.discovery_observation_storage_ready() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,pg_temp AS $ready$
 SELECT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.discovery_scans'::regclass
  AND tgname='require_discovery_observation' AND tgfoid='public.require_discovery_observation()'::regprocedure
  AND tgenabled='O' AND tgtype=21 AND tgdeferrable AND tginitdeferred AND NOT tgisinternal AND tgqual IS NULL)
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='milvago_storage.discovery_observations_overflow'::regclass
  AND tgname='reject_discovery_observation_overflow' AND tgfoid='public.reject_discovery_observation_overflow()'::regprocedure
  AND tgenabled='O' AND tgtype=7 AND NOT tgisinternal AND tgqual IS NULL)
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.organizations'::regclass
  AND tgname='start_discovery_observation_coverage' AND tgfoid='public.start_discovery_observation_coverage()'::regprocedure
  AND tgenabled='O' AND tgtype=5 AND NOT tgisinternal AND tgqual IS NULL)
 AND EXISTS(SELECT 1 FROM pg_class WHERE oid='public.discovery_observation_coverage'::regclass
  AND relowner=current_user::regrole AND relkind='r' AND relpersistence='p' AND relrowsecurity AND relforcerowsecurity)
 AND NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.oid IN('public.discovery_observations'::regclass,'public.discovery_observation_receipts'::regclass,'public.discovery_observation_coverage'::regclass)
  OR c.oid IN(SELECT inhrelid FROM pg_inherits WHERE inhparent IN('public.discovery_observations'::regclass,'public.discovery_observation_receipts'::regclass))
  GROUP BY c.oid,c.relowner,c.relpersistence,c.relrowsecurity,c.relforcerowsecurity,c.relacl
  HAVING c.relowner<>current_user::regrole OR c.relpersistence<>'p' OR NOT c.relrowsecurity OR NOT c.relforcerowsecurity
  OR EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner))
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent='public.discovery_observation_receipts'::regclass)
 AND EXISTS(SELECT 1 FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
  WHERE i.inhparent='public.discovery_observations'::regclass AND c.relname='discovery_observations_d'||to_char(statement_timestamp() AT TIME ZONE 'UTC','YYYYMMDD'));
$ready$;
REVOKE ALL ON FUNCTION public.discovery_observation_storage_ready() FROM PUBLIC;

-- Only the migration owner rewrites private envelopes. The runtime can
-- check completion for its tenant without access to any observation.
CREATE OR REPLACE FUNCTION public.discovery_vault_pending(p_org uuid)
RETURNS boolean LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off AS $pending$
DECLARE active_version bigint;
BEGIN
 IF p_org IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='discovery vault scope mismatch';
 END IF;
 SELECT content_key_version INTO STRICT active_version FROM public.organizations WHERE id=p_org;
 RETURN EXISTS (SELECT 1 FROM public.discovery_observations
   WHERE organization_id=p_org AND private_ciphertext<>'' AND private_until>statement_timestamp()
   AND NOT starts_with(private_ciphertext,'mv3.'||active_version::text||'.'));
END $pending$;
REVOKE ALL ON FUNCTION public.discovery_vault_pending(uuid) FROM PUBLIC;
