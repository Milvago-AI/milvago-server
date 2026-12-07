CREATE TABLE IF NOT EXISTS public.identity_binding_windows (
 organization_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
 device_id uuid NOT NULL,
 bound_at timestamptz NOT NULL CHECK(isfinite(bound_at)),
 until_at timestamptz NOT NULL CHECK(isfinite(until_at)),
 binding_period tstzrange NOT NULL,
 subject_id uuid NOT NULL,
 subject_present boolean NOT NULL,
 erased boolean NOT NULL,
 identity_until timestamptz NOT NULL CHECK(isfinite(identity_until)),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 PRIMARY KEY(organization_id,device_id,bound_at),
 UNIQUE(organization_id,device_id,binding_period WITHOUT OVERLAPS),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE,
 CHECK(until_at>bound_at AND until_at<=bound_at+interval '8 hours'),
 CHECK(binding_period=tstzrange(bound_at,until_at,'[)')),
 CHECK(identity_until>=until_at AND identity_until<=until_at+1095*interval '24 hours' AND expires_at>=identity_until AND expires_at<=until_at+1096*interval '24 hours'),
 CHECK(subject_present OR subject_id='00000000-0000-0000-0000-000000000000'::uuid),
 CHECK(NOT erased OR NOT subject_present)
) PARTITION BY HASH(organization_id,device_id);
ALTER TABLE public.identity_binding_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.identity_binding_windows FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.identity_binding_windows;
CREATE POLICY tenant ON public.identity_binding_windows
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.identity_binding_windows FROM PUBLIC;
DO $leaves$
DECLARE n integer; name text;
BEGIN
 FOR n IN 0..15 LOOP
  name:='identity_binding_windows_h'||lpad(n::text,2,'0');
  EXECUTE format('CREATE TABLE IF NOT EXISTS milvago_storage.%I PARTITION OF public.identity_binding_windows FOR VALUES WITH(MODULUS 16,REMAINDER %s)',name,n);
  EXECUTE format('ALTER TABLE milvago_storage.%I ENABLE ROW LEVEL SECURITY',name);
  EXECUTE format('ALTER TABLE milvago_storage.%I FORCE ROW LEVEL SECURITY',name);
  EXECUTE format('REVOKE ALL ON milvago_storage.%I FROM PUBLIC',name);
 END LOOP;
END $leaves$;
