package app

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Preparation is a bounded lookup of the unique commit in a captured signed
// head, not a current-identity proof. No network operation holds this transaction.
func (target *recoveryJournalPostgresTarget) prepareRecoveryHumanGenesis(ctx context.Context, head recoveryJournalHead, record recoveryJournalRecord) error {
	if head.GenesisSequence == 0 || record.Sequence != head.GenesisSequence || record.Envelope.Kind != "human_genesis" {
		return errRecoveryJournalEvidence
	}
	digest, err := verifyRecoveryJournalRecord(target.publicKeys[record.SigningKey], record.SigningKey, target.instance, head.GenesisSequence, record.Previous, record)
	if err != nil || digest != head.GenesisHash {
		return errRecoveryJournalEvidence
	}
	fact, err := openRecoveryJournalFact(target.erasureKeys[record.Envelope.KeyID], record.Envelope)
	if err != nil {
		return errRecoveryJournalEvidence
	}
	manifest, err := recoveryHumanGenesisFromFact(fact)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := target.begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	cursor, err := target.cursor(ctx, tx)
	if err != nil || cursor.Sequence >= head.GenesisSequence {
		return errRecoveryJournalEvidence
	}
	if err := verifyRecoveryJournalHead(target.publicKeys[target.signingKey], target.signingKey, target.instance, head.Challenge, cursor.Sequence, cursor.Hash, head, time.Unix(head.Issued, 0)); err != nil {
		return err
	}
	if err := validateRecoveryMembershipEpoch(ctx, tx, manifest.Profile); err != nil {
		return err
	}
	var root string
	if err := tx.QueryRow(ctx, `SELECT organization_id::text FROM public.app_config WHERE singleton`).Scan(&root); err != nil || root != manifest.Root {
		return errRecoveryJournalEvidence
	}
	if cursor.Sequence >= head.ProfileSequence {
		if err := target.checkMembershipProfile(ctx, tx, &head); err != nil {
			return err
		}
	}
	if err := target.cacheHumanRecord(ctx, tx, -1, record, digest); err != nil {
		return err
	}
	if err := confirmRecoveryJournalWAL(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (target *recoveryJournalPostgresTarget) cacheRecoveryHumanFragment(ctx context.Context, tx pgx.Tx, record recoveryJournalRecord, digest string, fact recoveryJournalFact) error {
	opened, err := openRecoveryJournalFact(target.erasureKeys[record.Envelope.KeyID], record.Envelope)
	if err != nil || opened != fact {
		return errRecoveryJournalEvidence
	}
	chunk, err := recoveryHumanJournalChunkFromFact(opened)
	if err != nil {
		return err
	}
	genesis, _, err := target.cachedHumanRecord(ctx, tx, -1)
	if err != nil {
		return errRecoveryJournalEvidence
	}
	genesisFact, err := openRecoveryJournalFact(target.erasureKeys[genesis.Envelope.KeyID], genesis.Envelope)
	if err != nil {
		return err
	}
	manifest, err := recoveryHumanGenesisFromFact(genesisFact)
	if err != nil || record.Sequence >= genesis.Sequence {
		return errRecoveryJournalEvidence
	}
	if err := validateRecoveryMembershipEpoch(ctx, tx, manifest.Profile); err != nil {
		return err
	}
	var profileSequence uint64
	if err := tx.QueryRow(ctx, `SELECT sequence FROM public.recovery_membership_binding WHERE instance=$1 AND epoch=$2`, target.instance, manifest.Profile).Scan(&profileSequence); err != nil || record.Sequence <= profileSequence {
		return errRecoveryJournalEvidence
	}
	// Other abandoned publications have no authority and do not consume space in
	// the only accepted graph's cache. Their chain position still commits normally.
	if opened.Organization != manifest.Root || chunk.Profile != manifest.Profile || chunk.Hash != manifest.Hash || chunk.Total != manifest.Parts {
		return nil
	}
	id, err := genesisFact.genesisPartEventID(target.instance, chunk.Index)
	if err != nil {
		return err
	}
	if record.Envelope.EventID != id {
		return nil
	}
	return target.cacheHumanRecord(ctx, tx, chunk.Index, record, digest)
}
