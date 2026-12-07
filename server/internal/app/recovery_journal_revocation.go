package app

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

var errRecoveryJournalFactPending = errors.New("recovery fact requires its complete application adapter")

// Reuse the credential state read under locks by existing device/API-key request
// paths. No source deletion, credential rotation or permissive action is implied.
// Account-wide revocation additionally requires the current identity adapter.
func applyRecoveryJournalCredentialRevocation(ctx context.Context, tx pgx.Tx, record recoveryJournalRecord, fact recoveryJournalFact) error {
	if record.Envelope.Kind != "revoke_identity" || !fact.valid(record.Envelope.Kind) {
		return errRecoveryJournalFactPending
	}
	var same bool
	if err := tx.QueryRow(ctx, `SELECT nullif(current_setting('milvago.organization_id',true),'')=$1`, fact.Organization).Scan(&same); err != nil || !same {
		return errRecoveryJournalEvidence
	}
	// A missing row predates this credential's creation or follows its removal.
	// It has no live secret to authorize. Newly enrolled credentials get new IDs.
	switch fact.TargetType {
	case "membership":
		return applyRecoveryJournalMembershipRevocation(ctx, tx, record, fact)
	case "device":
		_, err := tx.Exec(ctx, `UPDATE public.devices SET status='revoked' WHERE organization_id=$1 AND id=$2 AND status<>'revoked'`, fact.Organization, fact.Target)
		return err
	case "api_key":
		_, err := tx.Exec(ctx, `UPDATE public.api_keys SET revoked_at=clock_timestamp() WHERE organization_id=$1 AND id=$2 AND revoked_at IS NULL`, fact.Organization, fact.Target)
		return err
	default:
		return errRecoveryJournalFactPending
	}
}
