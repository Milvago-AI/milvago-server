CREATE TABLE IF NOT EXISTS public.health_provider_device_totals (
 organization_id uuid NOT NULL,device_id uuid NOT NULL,
 generation bigint NOT NULL CHECK(generation>0),
 provider text NOT NULL CHECK(provider ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
 revision bigint NOT NULL CHECK(revision>=0),
 current_reports bigint NOT NULL CHECK(current_reports>=0),
 previous_reports bigint NOT NULL CHECK(previous_reports>=0),
 navigations bigint NOT NULL CHECK(navigations>=0),
 network bigint NOT NULL CHECK(network>=0),dom bigint NOT NULL CHECK(dom>=0),
 responses bigint NOT NULL CHECK(responses>=0),previous_prompts bigint NOT NULL CHECK(previous_prompts>=0),
 CHECK(current_reports>0 OR (navigations=0 AND network=0 AND dom=0 AND responses=0)),
 CHECK(previous_reports>0 OR previous_prompts=0),
 PRIMARY KEY(organization_id,device_id,generation,provider,revision),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE TABLE IF NOT EXISTS public.health_provider_totals (
 organization_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
 generation bigint NOT NULL CHECK(generation>0),
 provider text NOT NULL CHECK(provider ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
 revision bigint NOT NULL CHECK(revision>=0),
 devices_reporting bigint NOT NULL CHECK(devices_reporting>=0),
 current_reports bigint NOT NULL CHECK(current_reports>=0),
 previous_reports bigint NOT NULL CHECK(previous_reports>=0),
 navigations bigint NOT NULL CHECK(navigations>=0),
 network bigint NOT NULL CHECK(network>=0),dom bigint NOT NULL CHECK(dom>=0),
 responses bigint NOT NULL CHECK(responses>=0),previous_prompts bigint NOT NULL CHECK(previous_prompts>=0),
 CHECK(current_reports>0 OR (devices_reporting=0 AND navigations=0 AND network=0 AND dom=0 AND responses=0)),
 CHECK(previous_reports>0 OR previous_prompts=0),
 PRIMARY KEY(organization_id,generation,provider,revision)
);
DO $security$
DECLARE relation_name text;part text;n integer;
BEGIN
 FOREACH relation_name IN ARRAY ARRAY['health_provider_device_totals','health_provider_totals'] LOOP
  EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',relation_name);
  EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY',relation_name);
  EXECUTE format('DROP POLICY IF EXISTS tenant ON public.%I',relation_name);
  EXECUTE format('CREATE POLICY tenant ON public.%I USING(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid) WITH CHECK(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid)',relation_name);
  EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC',relation_name);
  IF relation_name='health_provider_device_totals' THEN
   FOR n IN 0..15 LOOP
    part:=relation_name||'_h'||lpad(n::text,2,'0');
    EXECUTE format('CREATE TABLE IF NOT EXISTS milvago_storage.%I PARTITION OF public.%I FOR VALUES WITH (MODULUS 16, REMAINDER %s)',part,relation_name,n);
    EXECUTE format('ALTER TABLE milvago_storage.%I ENABLE ROW LEVEL SECURITY',part);
    EXECUTE format('ALTER TABLE milvago_storage.%I FORCE ROW LEVEL SECURITY',part);
    EXECUTE format('REVOKE ALL ON milvago_storage.%I FROM PUBLIC',part);
   END LOOP;
  END IF;
 END LOOP;
END $security$;

CREATE OR REPLACE FUNCTION public.require_health_provider_epoch_lock(tenant uuid)
RETURNS bigint LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp AS $context$
DECLARE active_generation bigint; key bigint:=hashtextextended('milvago/health-cache/'||tenant::text,0);
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 IF NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='advisory'
 AND l.mode='ExclusiveLock' AND l.objsubid=1 AND l.classid=((key>>32)&4294967295)::oid AND l.objid=(key&4294967295)::oid
 AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database())) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='health aggregate mutation requires its epoch publisher lock';
 END IF;
 SELECT e.generation INTO STRICT active_generation FROM public.health_provider_epochs e WHERE e.organization_id=tenant;
 RETURN active_generation;
END $context$;
REVOKE ALL ON FUNCTION public.require_health_provider_epoch_lock(uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.apply_health_provider_global_delta(tenant uuid,delta jsonb)
RETURNS bigint LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp AS $delta$
DECLARE active_generation bigint; changed bigint;
BEGIN
 active_generation:=public.require_health_provider_epoch_lock(tenant);
 IF jsonb_typeof(delta)<>'array' OR octet_length(delta::text)>8388608 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid health global delta envelope';
 END IF;
 IF jsonb_array_length(delta)>8192 THEN
  RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='health global delta exceeds its key bound';
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_to_recordset(delta) d(generation bigint) WHERE d.generation IS NULL OR d.generation<1 OR d.generation>active_generation) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='health global delta generation unavailable';
 END IF;
 LOCK TABLE ONLY public.health_provider_totals IN ROW EXCLUSIVE MODE NOWAIT;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_depend d JOIN pg_catalog.pg_constraint c ON c.oid=d.objid
 WHERE d.refclassid='pg_catalog.pg_class'::regclass AND d.refobjid='public.health_provider_totals'::regclass
 AND d.classid='pg_catalog.pg_constraint'::regclass AND d.deptype='n'
 AND c.contype='f' AND c.confrelid='public.health_provider_totals'::regclass)
 OR EXISTS(SELECT 1 FROM pg_trigger WHERE NOT tgisinternal AND tgrelid='public.health_provider_totals'::regclass) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='health global totals have unsupported dependent artifacts';
 END IF;
 PERFORM g.provider FROM public.health_provider_totals g
 JOIN jsonb_to_recordset(delta) d(generation bigint,provider text,revision bigint)
 ON g.organization_id=tenant AND g.generation=d.generation AND g.provider=d.provider AND g.revision=d.revision
 ORDER BY g.generation,g.provider,g.revision FOR UPDATE OF g NOWAIT;
 -- Compute real after-values before INSERT: negative deltas alone would fail
 -- nonnegative CHECKs before ON CONFLICT could update an existing row.
 INSERT INTO public.health_provider_totals AS g(organization_id,generation,provider,revision,devices_reporting,current_reports,previous_reports,navigations,network,dom,responses,previous_prompts)
 SELECT tenant,d.generation,d.provider,d.revision,
 coalesce(old.devices_reporting,0)+d.devices_reporting,coalesce(old.current_reports,0)+d.current_reports,
 coalesce(old.previous_reports,0)+d.previous_reports,coalesce(old.navigations,0)+d.navigations,
 coalesce(old.network,0)+d.network,coalesce(old.dom,0)+d.dom,coalesce(old.responses,0)+d.responses,
 coalesce(old.previous_prompts,0)+d.previous_prompts
 FROM jsonb_to_recordset(delta) d(generation bigint,provider text,revision bigint,devices_reporting bigint,current_reports bigint,
 previous_reports bigint,navigations bigint,network bigint,dom bigint,responses bigint,previous_prompts bigint)
 LEFT JOIN public.health_provider_totals old ON old.organization_id=tenant AND old.generation=d.generation AND old.provider=d.provider AND old.revision=d.revision
 ORDER BY d.generation,d.provider,d.revision
 ON CONFLICT(organization_id,generation,provider,revision) DO UPDATE SET devices_reporting=excluded.devices_reporting,
 current_reports=excluded.current_reports,previous_reports=excluded.previous_reports,navigations=excluded.navigations,
 network=excluded.network,dom=excluded.dom,responses=excluded.responses,previous_prompts=excluded.previous_prompts;
 GET DIAGNOSTICS changed=ROW_COUNT;
 DELETE FROM public.health_provider_totals g USING jsonb_to_recordset(delta) d(generation bigint,provider text,revision bigint)
 WHERE g.organization_id=tenant AND g.generation=d.generation AND g.provider=d.provider AND g.revision=d.revision
 AND g.current_reports=0 AND g.previous_reports=0;
 RETURN changed;
END $delta$;
REVOKE ALL ON FUNCTION public.apply_health_provider_global_delta(uuid,jsonb) FROM PUBLIC;

-- Transition relations include all affected rows, including the separate INSERT
-- and UPDATE portions of an upsert. Leaf statement triggers cover native FK
-- cascades/direct leaf maintenance; ordinary parent DML fires its parent only.
CREATE OR REPLACE FUNCTION public.project_health_provider_device_totals()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp AS $project$
DECLARE source_sql text; grouped jsonb; tenant uuid; tenants integer; delta jsonb;
BEGIN
 IF TG_LEVEL<>'STATEMENT' OR TG_WHEN<>'AFTER' OR NOT(
 TG_RELID='public.health_provider_device_totals'::regclass OR EXISTS(SELECT 1 FROM pg_inherits
 WHERE inhrelid=TG_RELID AND inhparent='public.health_provider_device_totals'::regclass)) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='health aggregate transition source unavailable';
 END IF;
 IF TG_OP='INSERT' THEN source_sql:='SELECT n.*,1::bigint AS sign FROM new_device_totals n';
 ELSIF TG_OP='DELETE' THEN source_sql:='SELECT o.*,-1::bigint AS sign FROM old_device_totals o';
 ELSIF TG_OP='UPDATE' THEN source_sql:='SELECT n.*,1::bigint AS sign FROM new_device_totals n UNION ALL SELECT o.*,-1::bigint AS sign FROM old_device_totals o';
 ELSE RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='health aggregate transition operation unavailable'; END IF;
 -- Only closed transition-relation identifiers above enter this SQL text.
 EXECUTE 'WITH changes AS MATERIALIZED('||source_sql||'), grouped AS(
 SELECT c.organization_id,c.generation,c.provider,c.revision,
 sum(c.sign*(c.navigations>0)::integer)::bigint devices_reporting,
 sum(c.sign*c.current_reports)::bigint current_reports,sum(c.sign*c.previous_reports)::bigint previous_reports,
 sum(c.sign*c.navigations)::bigint navigations,sum(c.sign*c.network)::bigint network,
 sum(c.sign*c.dom)::bigint dom,sum(c.sign*c.responses)::bigint responses,sum(c.sign*c.previous_prompts)::bigint previous_prompts
 FROM changes c WHERE EXISTS(SELECT 1 FROM public.organizations o WHERE o.id=c.organization_id)
 GROUP BY c.organization_id,c.generation,c.provider,c.revision)
 SELECT coalesce(jsonb_agg(to_jsonb(g) ORDER BY g.organization_id,g.generation,g.provider,g.revision),''[]''::jsonb) FROM grouped g
 WHERE g.devices_reporting<>0 OR g.current_reports<>0 OR g.previous_reports<>0 OR g.navigations<>0
 OR g.network<>0 OR g.dom<>0 OR g.responses<>0 OR g.previous_prompts<>0'
 INTO grouped;
 IF jsonb_array_length(grouped)=0 THEN RETURN NULL; END IF;
 IF octet_length(grouped::text)>8388608 OR jsonb_array_length(grouped)>8192 THEN
  RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='health transition aggregate exceeds its key bound';
 END IF;
 SELECT count(DISTINCT d.organization_id),min(d.organization_id::text)::uuid INTO tenants,tenant
 FROM jsonb_to_recordset(grouped) d(organization_id uuid);
 IF tenants<>1 THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='health aggregate transition requires one organization'; END IF;
 PERFORM public.require_identity_binding_context(tenant);
 -- A device cascade already owns child tuples. Never wait for an organization
 -- deleter that may itself be waiting for those tuples.
 PERFORM 1 FROM public.organizations WHERE id=tenant FOR KEY SHARE NOWAIT;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('milvago/health-cache/'||tenant::text,0)) THEN
  RAISE EXCEPTION USING ERRCODE='55P03',MESSAGE='health aggregate publisher is busy';
 END IF;
 SELECT coalesce(jsonb_agg(d.value-'organization_id'),'[]'::jsonb) INTO delta FROM jsonb_array_elements(grouped) d(value);
 PERFORM public.apply_health_provider_global_delta(tenant,delta);
 RETURN NULL;
END $project$;
REVOKE ALL ON FUNCTION public.project_health_provider_device_totals() FROM PUBLIC;

DO $transitions$
DECLARE schema_name text;relation_name text;n integer;
BEGIN
 FOR n IN -1..15 LOOP
  schema_name:=CASE WHEN n=-1 THEN 'public' ELSE 'milvago_storage' END;
  relation_name:=CASE WHEN n=-1 THEN 'health_provider_device_totals' ELSE 'health_provider_device_totals_h'||lpad(n::text,2,'0') END;
  EXECUTE format('CREATE OR REPLACE TRIGGER health_device_totals_insert AFTER INSERT ON %I.%I REFERENCING NEW TABLE AS new_device_totals FOR EACH STATEMENT EXECUTE FUNCTION public.project_health_provider_device_totals()',schema_name,relation_name);
  EXECUTE format('CREATE OR REPLACE TRIGGER health_device_totals_update AFTER UPDATE ON %I.%I REFERENCING OLD TABLE AS old_device_totals NEW TABLE AS new_device_totals FOR EACH STATEMENT EXECUTE FUNCTION public.project_health_provider_device_totals()',schema_name,relation_name);
  EXECUTE format('CREATE OR REPLACE TRIGGER health_device_totals_delete AFTER DELETE ON %I.%I REFERENCING OLD TABLE AS old_device_totals FOR EACH STATEMENT EXECUTE FUNCTION public.project_health_provider_device_totals()',schema_name,relation_name);
 END LOOP;
END $transitions$;

CREATE OR REPLACE FUNCTION public.apply_health_provider_device_delta(tenant uuid,delta jsonb)
RETURNS bigint LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp AS $device_delta$
DECLARE active_generation bigint; folded jsonb; devices uuid[]; locked integer; changed bigint; contract_ready boolean; nonnegative_delta boolean; keep_rows boolean;
BEGIN
 active_generation:=public.require_health_provider_epoch_lock(tenant);
 IF jsonb_typeof(delta)<>'array' OR octet_length(delta::text)>8388608 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid health device delta envelope';
 END IF;
 IF jsonb_array_length(delta)>8192 THEN
  RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='health device delta exceeds its key bound';
 END IF;
 IF jsonb_array_length(delta)=0 THEN RETURN 0; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_to_recordset(delta) d(generation bigint) WHERE d.generation IS NULL OR d.generation<1 OR d.generation>active_generation) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='health device delta generation unavailable';
 END IF;
 PERFORM 1 FROM public.readmodel_lock_parents(tenant);
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='health device delta organization unavailable'; END IF;
 SELECT array_agg(DISTINCT d.device ORDER BY d.device) INTO devices FROM jsonb_to_recordset(delta) d(device uuid);
 IF cardinality(devices)>500 THEN RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='health device delta exceeds its device bound'; END IF;
 SELECT count(*) INTO locked FROM public.readmodel_lock_devices(tenant,devices,false);
 IF locked<>cardinality(devices) THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='health device delta devices unavailable'; END IF;
 LOCK TABLE public.health_provider_device_totals IN ROW EXCLUSIVE MODE NOWAIT;
 -- Incoming foreign keys have a normal relation or column dependency.
 -- Seek the parent and each leaf, then check the actual constraint identity.
 IF EXISTS(SELECT 1 FROM(
  SELECT 'public.health_provider_device_totals'::regclass::oid AS relation_id
  UNION ALL SELECT inhrelid FROM pg_catalog.pg_inherits
  WHERE inhparent='public.health_provider_device_totals'::regclass
 ) target CROSS JOIN LATERAL(
  SELECT 1 FROM pg_catalog.pg_depend d JOIN pg_catalog.pg_constraint c ON c.oid=d.objid
  WHERE d.refclassid='pg_catalog.pg_class'::regclass AND d.refobjid=target.relation_id
  AND d.classid='pg_catalog.pg_constraint'::regclass AND d.deptype='n'
  AND c.contype='f' AND c.confrelid=target.relation_id LIMIT 1
 ) incoming) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='health device totals have unsupported dependent artifacts';
 END IF;
 WITH relations AS(SELECT 'public.health_provider_device_totals'::regclass::oid id UNION ALL
 SELECT inhrelid FROM pg_inherits WHERE inhparent='public.health_provider_device_totals'::regclass)
 SELECT count(*)=51 AND bool_and(t.tgenabled='O' AND t.tgnargs=0 AND t.tgqual IS NULL AND cardinality(t.tgattr)=0 AND NOT t.tgdeferrable
 AND t.tgfoid='public.project_health_provider_device_totals()'::regprocedure
 AND ((t.tgname='health_device_totals_insert' AND t.tgtype=4 AND t.tgoldtable IS NULL AND t.tgnewtable='new_device_totals')
 OR(t.tgname='health_device_totals_update' AND t.tgtype=16 AND t.tgoldtable='old_device_totals' AND t.tgnewtable='new_device_totals')
 OR(t.tgname='health_device_totals_delete' AND t.tgtype=8 AND t.tgoldtable='old_device_totals' AND t.tgnewtable IS NULL)))
 INTO contract_ready FROM relations r JOIN pg_trigger t ON t.tgrelid=r.id AND NOT t.tgisinternal;
 IF contract_ready IS NOT TRUE THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='health device delta requires every native transition producer'; END IF;
 SELECT jsonb_agg(to_jsonb(g) ORDER BY g.device,g.generation,g.provider,g.revision),
 coalesce(bool_and(coalesce(g.current_reports>=0 AND g.previous_reports>=0 AND g.navigations>=0 AND g.network>=0 AND g.dom>=0 AND g.responses>=0 AND g.previous_prompts>=0,false)),false),
 coalesce(bool_and(coalesce(g.current_reports>0 OR g.previous_reports>0,false)),false)
 INTO folded,nonnegative_delta,keep_rows FROM(
 SELECT d.device,d.generation,d.provider,d.revision,sum(d.current_reports)::bigint current_reports,
 sum(d.previous_reports)::bigint previous_reports,sum(d.navigations)::bigint navigations,
 sum(d.network)::bigint network,sum(d.dom)::bigint dom,sum(d.responses)::bigint responses,sum(d.previous_prompts)::bigint previous_prompts
 FROM jsonb_to_recordset(delta) d(device uuid,generation bigint,provider text,revision bigint,current_reports bigint,
 previous_reports bigint,navigations bigint,network bigint,dom bigint,responses bigint,previous_prompts bigint)
 GROUP BY d.device,d.generation,d.provider,d.revision) g;
 -- Pin existing tuples in key order and seek each complete key in its leaf.
 PERFORM c.device_id FROM(
  SELECT d.device,d.generation,d.provider,d.revision
  FROM jsonb_to_recordset(folded) d(device uuid,generation bigint,provider text,revision bigint)
  ORDER BY d.device,d.generation,d.provider,d.revision OFFSET 0
 ) d CROSS JOIN LATERAL(
  SELECT t.device_id FROM public.health_provider_device_totals t
  WHERE t.organization_id=tenant AND t.device_id=d.device
  AND t.generation=d.generation AND t.provider=d.provider AND t.revision=d.revision
  LIMIT 1 FOR UPDATE OF t NOWAIT
 ) c;
 INSERT INTO public.health_provider_device_totals AS c(organization_id,device_id,generation,provider,revision,current_reports,previous_reports,navigations,network,dom,responses,previous_prompts)
 SELECT tenant,d.device,d.generation,d.provider,d.revision,coalesce(old.current_reports,0)+d.current_reports,
 coalesce(old.previous_reports,0)+d.previous_reports,coalesce(old.navigations,0)+d.navigations,
 coalesce(old.network,0)+d.network,coalesce(old.dom,0)+d.dom,coalesce(old.responses,0)+d.responses,
 coalesce(old.previous_prompts,0)+d.previous_prompts
 FROM jsonb_to_recordset(folded) d(device uuid,generation bigint,provider text,revision bigint,current_reports bigint,
 previous_reports bigint,navigations bigint,network bigint,dom bigint,responses bigint,previous_prompts bigint)
 LEFT JOIN LATERAL(
  SELECT t.current_reports,t.previous_reports,t.navigations,t.network,t.dom,t.responses,t.previous_prompts
  FROM public.health_provider_device_totals t
  WHERE t.organization_id=tenant AND t.device_id=d.device
  AND t.generation=d.generation AND t.provider=d.provider AND t.revision=d.revision
  AND NOT nonnegative_delta
  LIMIT 1
 ) old ON true
 ORDER BY d.device,d.generation,d.provider,d.revision
 ON CONFLICT(organization_id,device_id,generation,provider,revision) DO UPDATE SET current_reports=CASE WHEN nonnegative_delta THEN c.current_reports+excluded.current_reports ELSE excluded.current_reports END,
 previous_reports=CASE WHEN nonnegative_delta THEN c.previous_reports+excluded.previous_reports ELSE excluded.previous_reports END,navigations=CASE WHEN nonnegative_delta THEN c.navigations+excluded.navigations ELSE excluded.navigations END,network=CASE WHEN nonnegative_delta THEN c.network+excluded.network ELSE excluded.network END,
 dom=CASE WHEN nonnegative_delta THEN c.dom+excluded.dom ELSE excluded.dom END,responses=CASE WHEN nonnegative_delta THEN c.responses+excluded.responses ELSE excluded.responses END,previous_prompts=CASE WHEN nonnegative_delta THEN c.previous_prompts+excluded.previous_prompts ELSE excluded.previous_prompts END;
 GET DIAGNOSTICS changed=ROW_COUNT;
 IF NOT keep_rows THEN
 DELETE FROM public.health_provider_device_totals c USING jsonb_to_recordset(folded) d(device uuid,generation bigint,provider text,revision bigint)
 WHERE c.organization_id=tenant AND c.device_id=d.device AND c.generation=d.generation AND c.provider=d.provider AND c.revision=d.revision
 AND c.current_reports=0 AND c.previous_reports=0;
 END IF;
 RETURN changed;
END $device_delta$;
REVOKE ALL ON FUNCTION public.apply_health_provider_device_delta(uuid,jsonb) FROM PUBLIC;
