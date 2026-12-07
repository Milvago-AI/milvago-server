CREATE OR REPLACE FUNCTION public.require_health_provider_observation_writers()
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE valid boolean;
BEGIN
 LOCK TABLE public.health_provider_observations IN ROW EXCLUSIVE MODE NOWAIT;
 -- PostgreSQL 18 records a normal relation or column dependency for
 -- each incoming foreign key. Resolve its OID through the reverse index,
 -- then check the actual constraint type and referenced relation.
 IF EXISTS(SELECT 1 FROM(
  SELECT 'public.health_provider_observations'::regclass::oid AS relation_id
  UNION ALL SELECT inhrelid FROM pg_catalog.pg_inherits
  WHERE inhparent='public.health_provider_observations'::regclass
 ) target CROSS JOIN LATERAL(
  SELECT 1 FROM pg_catalog.pg_depend d JOIN pg_catalog.pg_constraint c ON c.oid=d.objid
  WHERE d.refclassid='pg_catalog.pg_class'::regclass AND d.refobjid=target.relation_id
  AND d.classid='pg_catalog.pg_constraint'::regclass AND d.deptype='n'
  AND c.contype='f' AND c.confrelid=target.relation_id LIMIT 1
 ) incoming) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='health observations have unsupported dependent artifacts';
 END IF;
 WITH relations AS(SELECT 'public.health_provider_observations'::regclass::oid id UNION ALL
 SELECT inhrelid FROM pg_inherits WHERE inhparent='public.health_provider_observations'::regclass)
 SELECT count(*)=51 AND bool_and(t.tgenabled='O' AND t.tgnargs=0 AND t.tgqual IS NULL AND cardinality(t.tgattr)=0
 AND NOT t.tgdeferrable AND t.tgfoid='public.project_health_provider_observations()'::regprocedure
 AND ((t.tgname='health_observations_insert' AND t.tgtype=4 AND t.tgoldtable IS NULL AND t.tgnewtable='new_observations')
 OR(t.tgname='health_observations_update' AND t.tgtype=16 AND t.tgoldtable='old_observations' AND t.tgnewtable='new_observations')
 OR(t.tgname='health_observations_delete' AND t.tgtype=8 AND t.tgoldtable='old_observations' AND t.tgnewtable IS NULL)))
 INTO valid FROM relations r JOIN pg_trigger t ON t.tgrelid=r.id AND NOT t.tgisinternal;
 IF valid IS NOT TRUE THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='health observation transition producers are incomplete'; END IF;
END $guard$;
REVOKE ALL ON FUNCTION public.require_health_provider_observation_writers() FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.project_health_provider_observations()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp AS $project$
DECLARE source_sql text; grouped jsonb; delta jsonb; tenant uuid; tenants integer;
BEGIN
 IF TG_LEVEL<>'STATEMENT' OR TG_WHEN<>'AFTER' OR NOT(
 TG_RELID='public.health_provider_observations'::regclass OR EXISTS(SELECT 1 FROM pg_inherits
 WHERE inhrelid=TG_RELID AND inhparent='public.health_provider_observations'::regclass)) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='health observation transition source unavailable';
 END IF;
 IF TG_OP='INSERT' THEN source_sql:='SELECT n.*,1::bigint AS sign FROM new_observations n';
 ELSIF TG_OP='DELETE' THEN source_sql:='SELECT o.*,-1::bigint AS sign FROM old_observations o';
 ELSIF TG_OP='UPDATE' THEN source_sql:='SELECT n.*,1::bigint AS sign FROM new_observations n UNION ALL SELECT o.*,-1::bigint AS sign FROM old_observations o';
 ELSE RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='health observation transition operation unavailable'; END IF;
 -- A native device cascade also removes device totals. Its already-deleted
 -- device must not contribute a second subtraction through observation rows.
 EXECUTE 'WITH changes AS MATERIALIZED('||source_sql||'), grouped AS(
 SELECT c.organization_id,c.device_id AS device,c.generation,c.provider,c.revision,
 sum(c.sign*(c.stream=1)::integer)::bigint current_reports,
 sum(c.sign*(c.stream=2)::integer)::bigint previous_reports,
 sum(c.sign*CASE WHEN c.stream=1 THEN c.navigations ELSE 0 END)::bigint navigations,
 sum(c.sign*CASE WHEN c.stream=1 THEN c.network ELSE 0 END)::bigint network,
 sum(c.sign*CASE WHEN c.stream=1 THEN c.dom ELSE 0 END)::bigint dom,
 sum(c.sign*CASE WHEN c.stream=1 THEN c.responses ELSE 0 END)::bigint responses,
 sum(c.sign*CASE WHEN c.stream=2 THEN c.network+c.dom ELSE 0 END)::bigint previous_prompts
 FROM changes c WHERE c.generation>0 AND c.stream IN(1,2)
 AND EXISTS(SELECT 1 FROM public.devices d WHERE d.organization_id=c.organization_id AND d.id=c.device_id)
 GROUP BY c.organization_id,c.device_id,c.generation,c.provider,c.revision)
 SELECT coalesce(jsonb_agg(to_jsonb(g) ORDER BY g.organization_id,g.device,g.generation,g.provider,g.revision),''[]''::jsonb)
 FROM grouped g WHERE g.current_reports<>0 OR g.previous_reports<>0 OR g.navigations<>0
 OR g.network<>0 OR g.dom<>0 OR g.responses<>0 OR g.previous_prompts<>0' INTO grouped;
 IF jsonb_array_length(grouped)=0 THEN RETURN NULL; END IF;
 IF octet_length(grouped::text)>8388608 OR jsonb_array_length(grouped)>8192 THEN
  RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='health observation delta exceeds its key bound';
 END IF;
 SELECT count(DISTINCT d.organization_id),min(d.organization_id::text)::uuid INTO tenants,tenant
 FROM jsonb_to_recordset(grouped) d(organization_id uuid);
 IF tenants<>1 THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='health observation delta requires one organization'; END IF;
 PERFORM public.require_health_provider_epoch_lock(tenant);
 PERFORM public.require_health_provider_observation_writers();
 SELECT jsonb_agg(d.value-'organization_id') INTO delta FROM jsonb_array_elements(grouped)d(value);
 PERFORM public.apply_health_provider_device_delta(tenant,delta);
 RETURN NULL;
END $project$;
REVOKE ALL ON FUNCTION public.project_health_provider_observations() FROM PUBLIC;

DO $transitions$
DECLARE schema_name text;relation_name text;n integer;
BEGIN
 FOR n IN -1..15 LOOP
  schema_name:=CASE WHEN n=-1 THEN 'public' ELSE 'milvago_storage' END;
  relation_name:=CASE WHEN n=-1 THEN 'health_provider_observations' ELSE 'health_provider_observations_h'||lpad(n::text,2,'0') END;
  EXECUTE format('CREATE OR REPLACE TRIGGER health_observations_insert AFTER INSERT ON %I.%I REFERENCING NEW TABLE AS new_observations FOR EACH STATEMENT EXECUTE FUNCTION public.project_health_provider_observations()',schema_name,relation_name);
  EXECUTE format('CREATE OR REPLACE TRIGGER health_observations_update AFTER UPDATE ON %I.%I REFERENCING OLD TABLE AS old_observations NEW TABLE AS new_observations FOR EACH STATEMENT EXECUTE FUNCTION public.project_health_provider_observations()',schema_name,relation_name);
  EXECUTE format('CREATE OR REPLACE TRIGGER health_observations_delete AFTER DELETE ON %I.%I REFERENCING OLD TABLE AS old_observations FOR EACH STATEMENT EXECUTE FUNCTION public.project_health_provider_observations()',schema_name,relation_name);
 END LOOP;
END $transitions$;
