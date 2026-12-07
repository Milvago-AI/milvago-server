package app

import (
	"context"
	"crypto/ed25519"
	"time"
)

type recoveryJournalReplayCursor struct {
	Sequence uint64
	Hash     string
}

// The durable target must close its traffic gate before returning a cursor.
// apply must atomically commit the restrictive fact and its exact next cursor;
// unfinished erasure work must return an error without advancing that cursor.
// finish must recheck the fresh head deadline and current identity proof inside
// the transaction that opens traffic. No application target is enabled implicitly.
type recoveryJournalReplayTarget interface {
	beginRecovery(context.Context) (recoveryJournalReplayCursor, error)
	applyRecovery(context.Context, recoveryJournalReplayCursor, recoveryJournalRecord, string, recoveryJournalFact) error
	reconcileCurrentIdentity(context.Context) error
	finishRecovery(context.Context, recoveryJournalReplayCursor, recoveryJournalHead) error
}

type recoveryJournalReplay struct {
	source         *recoveryJournalClient
	target         recoveryJournalReplayTarget
	instance       string
	signingKey     string
	publicKeys     map[string]ed25519.PublicKey
	decryptionKeys map[string][]byte
}

type recoveryJournalReplayPass struct {
	Cursor  recoveryJournalReplayCursor
	Applied int
	Ready   bool
}

// The bounded controller remains unusable as a serving gate until a durable
// application target implements the fact, identity and atomic checkpoint contract.
func (replay *recoveryJournalReplay) batch(ctx context.Context, maximumPages int) (pass recoveryJournalReplayPass, resultErr error) {
	if replay.target == nil {
		return pass, errRecoveryJournalEvidence
	}
	cursor, err := replay.target.beginRecovery(ctx)
	if err != nil {
		return pass, err
	}
	pass.Cursor = cursor
	if replay.source == nil || maximumPages < 1 || maximumPages > 8 || !recoveryJournalHex(replay.instance, 32) ||
		!recoveryJournalHex(replay.signingKey, 32) || len(replay.publicKeys) < 1 || len(replay.publicKeys) > recoveryJournalKeyLimit || len(replay.publicKeys[replay.signingKey]) != ed25519.PublicKeySize ||
		len(replay.decryptionKeys) < 1 || len(replay.decryptionKeys) > recoveryJournalKeyLimit {
		return pass, errRecoveryJournalEvidence
	}
	for id, key := range replay.publicKeys {
		if !recoveryJournalHex(id, 32) || len(key) != ed25519.PublicKeySize {
			return pass, errRecoveryJournalEvidence
		}
	}
	for id, key := range replay.decryptionKeys {
		if !recoveryJournalHex(id, 32) || len(key) != 32 {
			return pass, errRecoveryJournalEvidence
		}
	}
	if !recoveryJournalCheckpoint(cursor.Sequence, cursor.Hash) {
		return pass, errRecoveryJournalEvidence
	}
	head, err := replay.source.head(ctx, cursor.Sequence, cursor.Hash)
	if err != nil {
		return pass, err
	}
	if err := replay.checkHead(cursor, head); err != nil {
		return pass, err
	}
	if head.GenesisSequence != 0 {
		preparer, ok := replay.target.(interface {
			prepareRecoveryHumanGenesis(context.Context, recoveryJournalHead, recoveryJournalRecord) error
		})
		if !ok {
			return pass, errRecoveryJournalEvidence
		}
		genesis, found, err := replay.source.humanGenesis(ctx, head)
		if err != nil || !found {
			return pass, errRecoveryJournalEvidence
		}
		if err := preparer.prepareRecoveryHumanGenesis(ctx, head, genesis); err != nil {
			return pass, err
		}
	}
	for page := 0; cursor.Sequence < head.Sequence && page < maximumPages; page++ {
		records, err := replay.source.page(ctx, cursor.Sequence, cursor.Hash, head)
		if err != nil {
			return pass, err
		}
		if uint64(len(records)) != min(head.Sequence-cursor.Sequence, uint64(recoveryJournalPageLimit)) {
			return pass, errRecoveryJournalEvidence
		}
		// Check the complete page before applying its first record. The target still
		// commits one fact at a time so a crash can resume its durable checkpoint.
		previous := cursor.Hash
		for n, record := range records {
			previous, err = verifyRecoveryJournalRecord(replay.publicKeys[record.SigningKey], record.SigningKey, replay.instance, cursor.Sequence+uint64(n)+1, previous, record)
			if err != nil {
				return pass, err
			}
		}
		if cursor.Sequence+uint64(len(records)) == head.Sequence && previous != head.Hash {
			return pass, errRecoveryJournalEvidence
		}
		for _, record := range records {
			digest, err := verifyRecoveryJournalRecord(replay.publicKeys[record.SigningKey], record.SigningKey, replay.instance, cursor.Sequence+1, cursor.Hash, record)
			if err != nil {
				return pass, err
			}
			fact, err := openRecoveryJournalFact(replay.decryptionKeys[record.Envelope.KeyID], record.Envelope)
			if err != nil {
				return pass, err
			}
			if applier, ok := replay.target.(interface {
				applyRecoveryFromSource(context.Context, *recoveryJournalClient, recoveryJournalReplayCursor, recoveryJournalRecord, string, recoveryJournalFact) error
			}); ok && (record.Envelope.Kind == "human_change" || record.Envelope.Kind == "revoke_identity") {
				err = applier.applyRecoveryFromSource(ctx, replay.source, cursor, record, digest, fact)
			} else {
				err = replay.target.applyRecovery(ctx, cursor, record, digest, fact)
			}
			if err != nil {
				return pass, err
			}
			cursor = recoveryJournalReplayCursor{Sequence: record.Sequence, Hash: digest}
			pass.Cursor, pass.Applied = cursor, pass.Applied+1
		}
	}
	if cursor.Sequence != head.Sequence {
		return pass, nil
	}
	if verifier, ok := replay.target.(interface {
		verifyRecoveryMembershipProfile(context.Context, recoveryJournalHead) error
	}); ok {
		if err := verifier.verifyRecoveryMembershipProfile(ctx, head); err != nil {
			return pass, err
		}
	} else if head.ProfileSequence != 0 {
		return pass, errRecoveryJournalEvidence
	}
	if err := replay.target.reconcileCurrentIdentity(ctx); err != nil {
		return pass, err
	}
	// Identity reconciliation and a long replay can outlive the first head or race
	// new restrictive facts. Only a new challenge can authorize the final gate.
	current, err := replay.source.head(ctx, cursor.Sequence, cursor.Hash)
	if err != nil {
		return pass, err
	}
	if err := replay.checkHead(cursor, current); err != nil {
		return pass, err
	}
	if current.Sequence != cursor.Sequence {
		return pass, nil
	}
	finish, cancel := context.WithDeadline(ctx, time.Unix(current.Expires, 0))
	defer cancel()
	if err := replay.target.finishRecovery(finish, cursor, current); err != nil {
		return pass, err
	}
	pass.Ready = true
	return pass, nil
}

func (replay *recoveryJournalReplay) checkHead(cursor recoveryJournalReplayCursor, head recoveryJournalHead) error {
	return verifyRecoveryJournalHead(replay.publicKeys[replay.signingKey], replay.signingKey, replay.instance, head.Challenge, cursor.Sequence, cursor.Hash, head, time.Now())
}
