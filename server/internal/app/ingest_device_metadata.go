package app

import (
	"context"

	"github.com/jackc/pgx/v5"
)

type ingestDeviceMetadata struct {
	Kind                                 string
	RetentionDays                        int
	DLPRevision                          int64
	policyBase, plainBase, plainRevision int64
	policyVersion                        int16
	hasDelivery                          bool
}

// These live reads share one statement and the request's existing device/policy
// locks. Retention stays pinned until commit; no process-local policy is cached.
func readIngestDeviceMetadata(ctx context.Context, tx pgx.Tx, org, device string) (ingestDeviceMetadata, error) {
	var out ingestDeviceMetadata
	err := tx.QueryRow(ctx, `SELECT d.kind,s.retention_days,
 coalesce(v.revision,0),coalesce(v.base_revision,0),coalesce(v.plain_base_revision,0),
 coalesce(v.plain_revision,0),coalesce(v.policy_version,0), v.device_id IS NOT NULL
 FROM public.devices d JOIN public.settings s ON s.organization_id=d.organization_id
 LEFT JOIN public.dlp_device_policy_versions v ON v.organization_id=d.organization_id AND v.device_id=d.id
 WHERE d.organization_id=$1 AND d.id=$2 FOR SHARE OF s`, org, device).Scan(&out.Kind, &out.RetentionDays, &out.DLPRevision, &out.policyBase, &out.plainBase, &out.plainRevision, &out.policyVersion, &out.hasDelivery)
	return out, err
}
