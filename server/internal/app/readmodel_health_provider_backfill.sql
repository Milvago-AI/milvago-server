CREATE TABLE IF NOT EXISTS public.health_provider_backfills(
 organization_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
 day date NOT NULL CHECK(isfinite(day)),
 minimum_window timestamptz NOT NULL CHECK(isfinite(minimum_window)),
 window_end timestamptz NOT NULL CHECK(isfinite(window_end)),
 device_id uuid NOT NULL,report_id uuid NOT NULL,
 received_at timestamptz NOT NULL CHECK(isfinite(received_at)),
 cursor_set boolean NOT NULL,complete boolean NOT NULL,
 updated_at timestamptz NOT NULL CHECK(isfinite(updated_at)),
 PRIMARY KEY(organization_id,day),
 CHECK(NOT cursor_set OR (received_at>=day::timestamp AT TIME ZONE 'UTC' AND received_at<(day+1)::timestamp AT TIME ZONE 'UTC'))
);
ALTER TABLE public.health_provider_backfills ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.health_provider_backfills FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.health_provider_backfills;
CREATE POLICY tenant ON public.health_provider_backfills
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.health_provider_backfills FROM PUBLIC;
