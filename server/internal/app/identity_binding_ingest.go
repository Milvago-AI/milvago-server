package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Transform only the compiled edition's source template. The function signature
// stays stable so older serving processes also receive the database-side fence.
func identityBindingIngestDDL(ctx context.Context, tx pgx.Tx, ddl string) (string, bool, error) {
	ready, err := identityBindingProtocolAvailable(ctx, tx)
	if err != nil || !ready {
		return ddl, false, err
	}
	floor := strings.Count(ingestPipelineSignature, ",") + 1
	legacy := fmt.Sprintf("(SELECT collaborator_id FROM public.device_collaborators WHERE device_id=$2 AND bound_at<=$18::timestamptz AND expires_at>$18::timestamptz AND expires_at>now() AND $18::timestamptz >= $%d::timestamptz)", floor)
	changes := [][2]string{
		{")), inserted AS (", ")), identity_guard AS MATERIALIZED (\n SELECT binding.* FROM plan_guard CROSS JOIN LATERAL public.resolve_identity_binding($1,$2,$4) binding\n), inserted AS ("},
		{legacy, fmt.Sprintf("CASE WHEN $4::timestamptz >= $%d::timestamptz THEN identity_guard.collaborator END", floor)},
		{"$19,$20,$21,$22,$23,$24,$25", fmt.Sprintf("$19,$20,$21,$22,CASE WHEN identity_guard.identity_allowed AND $4::timestamptz >= $%d::timestamptz THEN $23 ELSE '' END,CASE WHEN identity_guard.identity_allowed AND $4::timestamptz >= $%d::timestamptz THEN $24 ELSE '' END,$25", floor, floor)},
		{"FROM plan_guard WHERE NOT EXISTS", "FROM identity_guard WHERE NOT identity_guard.erased AND NOT EXISTS"},
	}
	for _, change := range changes {
		if strings.Count(ddl, change[0]) != 1 {
			return "", false, errors.New("identity binding ingestion source contract changed")
		}
		ddl = strings.Replace(ddl, change[0], change[1], 1)
	}
	return ddl, true, nil
}
