package app

import (
	"context"

	"github.com/jackc/pgx/v5"
)

type ingestDeviceMetadata struct {
	Kind          string
	RetentionDays int
	DLPRevision   int64
}

// These live reads share one statement and the request's existing device/policy
// locks. Retention stays pinned until commit; no process-local policy is cached.
func readIngestDeviceMetadata(ctx context.Context, tx pgx.Tx, org, device string) (ingestDeviceMetadata, error) {
	var out ingestDeviceMetadata
	err := tx.QueryRow(ctx, `SELECT d.kind,s.retention_days,
 coalesce((SELECT v.revision FROM public.dlp_device_policy_versions v WHERE v.organization_id=d.organization_id AND v.device_id=d.id),0::bigint)
 FROM public.devices d JOIN public.settings s ON s.organization_id=d.organization_id
 WHERE d.organization_id=$1 AND d.id=$2 FOR SHARE OF s`, org, device).Scan(&out.Kind, &out.RetentionDays, &out.DLPRevision)
	return out, err
}
