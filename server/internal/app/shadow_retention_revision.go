package app

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// A plain v2/v3 client originally received the effective Shadow revision. Once
// an installation also uses enriched policies, that number can coincide with an
// older signed revision. Give each plain delivery its own number in the same
// device sequence, while allowing both current clients to keep their queues.
func plainPolicyRevision(ctx context.Context, tx pgx.Tx, device string, base int64) (int64, error) {
	var revision int64
	err := tx.QueryRow(ctx, `UPDATE dlp_device_policy_versions SET
 plain_revision=CASE WHEN plain_base_revision=$2 THEN plain_revision
 ELSE GREATEST($2::bigint+1,revision+1,plain_revision+1) END, plain_base_revision=$2
 WHERE device_id=$1 RETURNING plain_revision`, device, base).Scan(&revision)
	if err == pgx.ErrNoRows {
		return base, nil
	}
	return revision, err
}

type retentionRevisions struct {
	plain, enriched int64
}

func (r retentionRevisions) allows(revision int64) bool {
	return revision > 0 && (revision == r.plain || revision == r.enriched)
}

// The caller holds the shared policy barrier and device row lock for the
// entire batch. Historical DLP metadata has a separate authorization path.
func (m ingestDeviceMetadata) retention(base int64) retentionRevisions {
	if base <= 0 {
		return retentionRevisions{}
	}
	if !m.hasDelivery {
		return retentionRevisions{plain: base}
	}
	var r retentionRevisions
	if m.plainBase == base {
		r.plain = m.plainRevision
	}
	if m.policyBase == base && m.policyVersion >= 2 && m.policyVersion <= 5 {
		r.enriched = m.DLPRevision
	}
	return r
}
