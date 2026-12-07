CREATE TABLE public.historical_budget (
 singleton boolean PRIMARY KEY CHECK(singleton),
 max_jobs integer NOT NULL CHECK(max_jobs BETWEEN 1 AND 4096),
 max_bytes bigint NOT NULL CHECK(max_bytes BETWEEN 1048576 AND 68719476736),
 org_jobs integer NOT NULL CHECK(org_jobs BETWEEN 1 AND max_jobs),
 org_bytes bigint NOT NULL CHECK(org_bytes BETWEEN 1 AND max_bytes),
 actor_jobs integer NOT NULL CHECK(actor_jobs BETWEEN 1 AND org_jobs),
 actor_bytes bigint NOT NULL CHECK(actor_bytes BETWEEN 1 AND org_bytes),
 reserved_jobs integer NOT NULL CHECK(reserved_jobs BETWEEN 0 AND max_jobs),
 reserved_bytes bigint NOT NULL CHECK(reserved_bytes BETWEEN 0 AND max_bytes),
 api_role text NOT NULL CHECK(octet_length(api_role)<=63)
);
-- This private directory survives deletion of an application organization, so
-- maintenance can still find and collect its expired jobs without bypassing RLS.
CREATE TABLE public.historical_tenants (
 organization_id uuid PRIMARY KEY
);
CREATE TABLE public.historical_jobs (
 organization_id uuid NOT NULL,
 job_id uuid NOT NULL,
 actor_id uuid NOT NULL,
 key_id text NOT NULL CHECK(key_id ~ '^[0-9a-f]{32}$'),
 authority text NOT NULL CHECK(authority ~ '^[0-9a-f]{64}$'),
 created_at timestamptz NOT NULL CHECK(isfinite(created_at)),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at) AND expires_at=created_at+interval '24 hours'),
 request_cipher bytea NOT NULL CHECK(octet_length(request_cipher) BETWEEN 29 AND 32796),
 state text NOT NULL CHECK(state IN('queued','running','complete','cancelled','failed')),
 reserved_bytes bigint NOT NULL CHECK(reserved_bytes BETWEEN 29 AND 68719476736),
 used_bytes bigint NOT NULL CHECK(used_bytes BETWEEN octet_length(request_cipher) AND reserved_bytes),
 page_count integer NOT NULL CHECK(page_count BETWEEN 0 AND 65536),
 lease_id uuid,
 lease_until timestamptz CHECK(isfinite(lease_until) AND lease_until<=expires_at),
 attempts integer NOT NULL CHECK(attempts BETWEEN 0 AND 32),
 family text NOT NULL CHECK(family IN('events','conversations','inventory','health','discovery','dlp','audit')),
 query_from timestamptz NOT NULL CHECK(isfinite(query_from) AND query_from>='1970-01-01 UTC'::timestamptz),
 query_until timestamptz NOT NULL CHECK(isfinite(query_until) AND query_until>query_from AND query_until<=created_at
 AND query_until-query_from<=interval '1095 days'),
 include_content boolean NOT NULL CHECK(NOT include_content OR family IN('events','conversations','dlp')),
 include_identity boolean NOT NULL CHECK(NOT include_identity OR family<>'health'),
 checkpoint_index bigint NOT NULL DEFAULT 0 CHECK(checkpoint_index BETWEEN 0 AND 4294967295),
 cursor_cipher bytea CHECK(octet_length(cursor_cipher) BETWEEN 29 AND 8220),
 checkpoint_digest bytea CHECK(octet_length(checkpoint_digest)=32),
 -- Catalog-validated capability fence: older stores cannot claim newer formats.
 reader_protocol smallint NOT NULL DEFAULT 1 CHECK(reader_protocol=1),
 CHECK((checkpoint_index=0)=(checkpoint_digest IS NULL)),
 CHECK(checkpoint_index>0 OR cursor_cipher IS NULL),
 CHECK(state<>'complete' OR cursor_cipher IS NULL),
 PRIMARY KEY(organization_id,job_id),
 FOREIGN KEY(organization_id) REFERENCES public.historical_tenants(organization_id),
 CHECK((state='running')=(lease_id IS NOT NULL AND lease_until IS NOT NULL)),
 CHECK((lease_id IS NULL)=(lease_until IS NULL)),
 CHECK(state<>'queued' OR (page_count=0 AND attempts=0 AND checkpoint_index=0)),
 CHECK(state<>'running' OR attempts>0)
);
CREATE TABLE public.historical_pages (
 organization_id uuid NOT NULL,
 job_id uuid NOT NULL,
 page_index integer NOT NULL CHECK(page_index BETWEEN 0 AND 65535),
 result_cipher bytea NOT NULL CHECK(octet_length(result_cipher) BETWEEN 29 AND 1048604),
 PRIMARY KEY(organization_id,job_id,page_index),
 FOREIGN KEY(organization_id,job_id) REFERENCES public.historical_jobs(organization_id,job_id)
);
CREATE INDEX historical_jobs_actor ON public.historical_jobs(organization_id,actor_id,job_id) INCLUDE(reserved_bytes);
CREATE INDEX historical_jobs_work ON public.historical_jobs(organization_id,state,lease_until,created_at,job_id);
CREATE INDEX historical_jobs_expiry ON public.historical_jobs(organization_id,expires_at,job_id);
ALTER TABLE public.historical_budget ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.historical_budget FORCE ROW LEVEL SECURITY;
ALTER TABLE public.historical_tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.historical_tenants FORCE ROW LEVEL SECURITY;
ALTER TABLE public.historical_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.historical_jobs FORCE ROW LEVEL SECURITY;
ALTER TABLE public.historical_pages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.historical_pages FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_budget ON public.historical_budget TO CURRENT_USER USING(singleton) WITH CHECK(singleton);
CREATE POLICY owner_directory ON public.historical_tenants TO CURRENT_USER USING(true) WITH CHECK(true);
CREATE POLICY owner_tenant ON public.historical_jobs TO CURRENT_USER
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
CREATE POLICY owner_tenant ON public.historical_pages TO CURRENT_USER
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.historical_budget,public.historical_tenants,public.historical_jobs,public.historical_pages FROM PUBLIC;
