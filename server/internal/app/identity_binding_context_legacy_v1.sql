CREATE OR REPLACE FUNCTION public.require_identity_binding_context(tenant uuid)
RETURNS void LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $context$
DECLARE valid boolean;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity binding organization scope mismatch';
 END IF;
 IF current_setting('transaction_isolation')<>'read committed' THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity binding requires a fresh statement';
 END IF;
 WITH RECURSIVE up(id,parent_id,depth) AS(
 SELECT o.id,o.parent_id,0 FROM public.organizations o WHERE o.id=tenant
 UNION ALL SELECT o.id,o.parent_id,u.depth+1 FROM up u JOIN public.organizations o ON o.id=u.parent_id WHERE u.depth<20)
 SELECT count(*) BETWEEN 1 AND 21 AND coalesce(bool_or(u.parent_id IS NULL),false)
 AND coalesce(bool_and(EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='advisory'
 AND l.mode IN('ShareLock','ExclusiveLock') AND l.objsubid=1
 AND l.classid=((hashtextextended('milvago-barrier:'||u.id::text,0)>>32)&4294967295)::oid
 AND l.objid=(hashtextextended('milvago-barrier:'||u.id::text,0)&4294967295)::oid
 AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database()))),false) INTO valid FROM up u;
 IF valid IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity binding requires its complete privacy chain';
 END IF;
END $context$;
REVOKE ALL ON FUNCTION public.require_identity_binding_context(uuid) FROM PUBLIC;
