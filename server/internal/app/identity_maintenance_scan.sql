CREATE TABLE IF NOT EXISTS public.identity_maintenance_scan (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations(id) ON DELETE CASCADE,
 subject_id uuid NOT NULL,
 cursor_set boolean NOT NULL,
 updated_at timestamptz NOT NULL CHECK(isfinite(updated_at))
);
ALTER TABLE public.identity_maintenance_scan ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.identity_maintenance_scan FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.identity_maintenance_scan;
CREATE POLICY tenant ON public.identity_maintenance_scan
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.identity_maintenance_scan FROM PUBLIC;
