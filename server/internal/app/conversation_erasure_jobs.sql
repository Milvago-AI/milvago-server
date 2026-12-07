CREATE TABLE IF NOT EXISTS public.conversation_erasure_jobs (
 organization_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
 subject_id uuid NOT NULL,
 job_id uuid NOT NULL,
 phase text NOT NULL CHECK(phase IN ('shadow','other_artifacts','awaiting_authority')),
 lease_id uuid NOT NULL,
 lease_until timestamptz NOT NULL CHECK(isfinite(lease_until)),
 revision bigint NOT NULL CHECK(revision>0),
 fact_count bigint NOT NULL CHECK(fact_count>=0),
 reference_count bigint NOT NULL CHECK(reference_count>=0),
 pass_count bigint NOT NULL CHECK(pass_count>=0),
 created_at timestamptz NOT NULL CHECK(isfinite(created_at)),
 updated_at timestamptz NOT NULL CHECK(isfinite(updated_at)),
 PRIMARY KEY(organization_id,subject_id)
);
ALTER TABLE public.conversation_erasure_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.conversation_erasure_jobs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.conversation_erasure_jobs;
CREATE POLICY tenant ON public.conversation_erasure_jobs
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.conversation_erasure_jobs FROM PUBLIC;

CREATE TABLE IF NOT EXISTS public.identity_erasure_repair_fences (
 organization_id uuid NOT NULL,
 subject_id uuid NOT NULL,
 job_id uuid NOT NULL,
 repair_before timestamptz NOT NULL CHECK(isfinite(repair_before)),
 PRIMARY KEY(organization_id,subject_id),
 FOREIGN KEY(organization_id,subject_id) REFERENCES public.conversation_erasure_jobs(organization_id,subject_id) ON DELETE CASCADE
);
ALTER TABLE public.identity_erasure_repair_fences ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.identity_erasure_repair_fences FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.identity_erasure_repair_fences;
CREATE POLICY tenant ON public.identity_erasure_repair_fences
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.identity_erasure_repair_fences FROM PUBLIC;

-- Keep a pending subject from being associated again while bounded erasure is
-- draining. The API supplies current OIDC authority; this is only a local hold.
CREATE OR REPLACE FUNCTION public.require_identity_not_erasing(tenant uuid,identity_digest text)
RETURNS void LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $hold$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity association organization scope mismatch';
 END IF;
 IF identity_digest !~ '^[0-9a-f]{64}$' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid identity association digest';
 END IF;
 IF NOT EXISTS(WITH key AS(SELECT hashtextextended('milvago-barrier:'||tenant::text,0) id)
 SELECT 1 FROM pg_locks l,key k WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='advisory'
 AND l.mode IN('ShareLock','ExclusiveLock') AND l.objsubid=1
 AND l.classid=((k.id>>32)&4294967295)::oid AND l.objid=(k.id&4294967295)::oid
 AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database())) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity association requires its privacy pin';
 END IF;
 IF EXISTS(SELECT 1 FROM public.collaborators c JOIN public.conversation_erasure_jobs j
 ON j.organization_id=c.organization_id AND j.subject_id=c.id
 WHERE c.organization_id=tenant AND c.subject=identity_digest) THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_erasure_pending',MESSAGE='identity erasure is pending';
 END IF;
END $hold$;
REVOKE ALL ON FUNCTION public.require_identity_not_erasing(uuid,text) FROM PUBLIC;
