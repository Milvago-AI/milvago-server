package app

import (
	"context"

	"github.com/jackc/pgx/v5"
)

type recoveryJournalAcceptance struct {
	EventID string
	Record  recoveryJournalRecord
}

// Call only after request authorization, required MFA and audit preparation in
// this transaction. A staged intent alone never means external acceptance.
// A signed receipt certifies external acceptance only. The caller separately
// decides whether its local work is complete or pending. Lost replies retain the
// stable operation ID, including when a restrictive local change already committed.
func commitAuthorizedRecoveryIntent(ctx context.Context, tx pgx.Tx, creator *recoveryJournalIntentCreator, client *recoveryJournalClient,
	org, eventID, kind string, fact recoveryJournalFact) (acceptance recoveryJournalAcceptance, resultErr error) {
	if tx == nil || !creator.valid() || client == nil || client.instance != creator.instance {
		return acceptance, errRecoveryJournalEvidence
	}
	event, err := creator.stage(ctx, tx, org, eventID, kind, fact)
	if err != nil {
		return acceptance, err
	}
	acceptance.EventID = eventID
	if err := tx.Commit(ctx); err != nil {
		return acceptance, errRecoveryJournalEvidence
	}
	// No request connection, privacy lock or source row lock crosses this call.
	record, err := client.append(ctx, event)
	if err != nil {
		return acceptance, err
	}
	acceptance.Record = record
	return acceptance, nil
}
