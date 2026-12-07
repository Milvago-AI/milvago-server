package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// Capture the trigger's exact durable cutoff, not a newly evaluated moving
// retention expression. Restoring the full policy is a separate replay obligation.
func (authority *recoveryJournalMutationAuthority) commitRetentionFloor(ctx context.Context, tx pgx.Tx, org, family string) error {
	if authority == nil || !authority.creator.valid() || authority.client == nil || authority.client.instance != authority.creator.instance || (family != "business" && family != "identity") {
		return errRecoveryJournalEvidence
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, authority.creator.instance); err != nil {
		return errRecoveryJournalEvidence
	}
	var floor int64
	if err := tx.QueryRow(ctx, `SELECT public.recovery_journal_retention_floor($1,$2,$3)`, org, authority.creator.instance, family).Scan(&floor); err != nil {
		return errRecoveryJournalEvidence
	}
	fact := recoveryJournalFact{Version: 1, Organization: org, TargetType: family, FloorMicros: floor}
	digest := sha256.Sum256([]byte("milvago/recovery/retention-floor/v1\x00" + org + "\x00" + family + "\x00" + strconv.FormatInt(floor, 10)))
	accepted, err := commitAuthorizedRecoveryIntent(ctx, tx, authority.creator, authority.client, org, hex.EncodeToString(digest[:16]), "retention_floor", fact)
	if err != nil || accepted.Record.Sequence == 0 {
		return errRecoveryJournalEvidence
	}
	return nil
}
