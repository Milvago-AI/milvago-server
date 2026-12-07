package app

import (
	"context"
	"time"
)

const recoveryJournalPageLimit = 16

func (store *recoveryJournalStore) head(ctx context.Context, challenge string) (recoveryJournalHead, error) {
	if !recoveryJournalHex(challenge, 64) || challenge == recoveryJournalRootHash {
		return recoveryJournalHead{}, errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := store.begin(ctx)
	if err != nil {
		return recoveryJournalHead{}, err
	}
	defer rollbackReadmodelWork(tx)
	// Serialize the observation with committed appends, including an empty journal.
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('milvago/recovery/journal/'||$1,0))`, store.instance); err != nil {
		return recoveryJournalHead{}, err
	}
	sequence, hash, err := store.last(ctx, tx)
	if err != nil {
		return recoveryJournalHead{}, err
	}
	profile, err := store.membershipProfileCursor(ctx, tx)
	if err != nil || !recoveryJournalProfileCheckpoint(profile.Sequence, profile.Hash, sequence, hash) {
		return recoveryJournalHead{}, errRecoveryJournalEvidence
	}
	genesis, err := store.humanGenesisCursor(ctx, tx)
	if err != nil || !recoveryJournalGenesisCheckpoint(profile, genesis, sequence, hash) {
		return recoveryJournalHead{}, errRecoveryJournalEvidence
	}
	// A signed head is recovery authority. Do not sign a nonempty prefix
	// based on a read-only commit after a locally visible uncertain append.
	if sequence != 0 {
		if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
			return recoveryJournalHead{}, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return recoveryJournalHead{}, err
	}
	return signRecoveryJournalHeadWithGenesis(store.privateKey, store.signingKey, store.instance, sequence, hash, challenge, time.Now(), profile, genesis)
}

// Pages are bounded by both record count and the protocol's per-record byte cap.
// The caller must obtain a fresh signed head and verify every page before replay.
func (store *recoveryJournalStore) page(ctx context.Context, after uint64, previous string, through uint64, headHash string) ([]recoveryJournalRecord, error) {
	if !recoveryJournalCheckpoint(after, previous) || !recoveryJournalCheckpoint(through, headHash) || after > through || (after == through && previous != headHash) {
		return nil, errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := store.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollbackReadmodelWork(tx)
	if through > 0 {
		var wire, storedHash []byte
		if err = tx.QueryRow(ctx, `SELECT record,record_hash FROM public.recovery_journal_records WHERE instance=$1 AND sequence=$2`, store.instance, through).Scan(&wire, &storedHash); err != nil {
			return nil, errRecoveryJournalEvidence
		}
		_, digest, err := store.checkedRecord(wire, storedHash, through)
		if err != nil || digest != headHash {
			return nil, errRecoveryJournalEvidence
		}
	}
	expected := through - after
	if expected > recoveryJournalPageLimit {
		expected = recoveryJournalPageLimit
	}
	rows, err := tx.Query(ctx, `SELECT sequence,record,record_hash FROM public.recovery_journal_records
 WHERE instance=$1 AND sequence>$2 AND sequence<=$3 ORDER BY sequence LIMIT $4`, store.instance, after, through, recoveryJournalPageLimit)
	if err != nil {
		return nil, err
	}
	records := make([]recoveryJournalRecord, 0, int(expected))
	for rows.Next() {
		var sequence uint64
		var wire, storedHash []byte
		if err = rows.Scan(&sequence, &wire, &storedHash); err != nil {
			rows.Close()
			return nil, err
		}
		record, digest, verifyErr := store.checkedRecord(wire, storedHash, sequence)
		if verifyErr != nil || sequence != after+uint64(len(records))+1 || record.Previous != previous {
			rows.Close()
			return nil, errRecoveryJournalEvidence
		}
		previous = digest
		records = append(records, record)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if uint64(len(records)) != expected || (after+expected == through && previous != headHash) {
		return nil, errRecoveryJournalEvidence
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return records, nil
}
