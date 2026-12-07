package app

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type recoveryErasureHistoryPass struct {
	Worked, Exhausted bool
}

// No artifact decryption key is needed. The externally authorized record,
// blocked boot and same-transaction checkpoint row restrict this pass to one
// tenant's cancelled history. This is not a proof of complete erasure.
func (target *recoveryJournalPostgresTarget) cleanupErasureHistory(ctx context.Context, expected recoveryJournalReplayCursor, record recoveryJournalRecord, digest string, store *historicalJobStore) (recoveryErasureHistoryPass, error) {
	var pass recoveryErasureHistoryPass
	if !recoveryJournalCheckpoint(expected.Sequence, expected.Hash) || record.Envelope.Kind != "erase_subject" {
		return pass, errRecoveryJournalEvidence
	}
	actual, err := verifyRecoveryJournalRecord(target.publicKeys[record.SigningKey], record.SigningKey, target.instance, expected.Sequence+1, expected.Hash, record)
	if err != nil || actual != digest {
		return pass, errRecoveryJournalEvidence
	}
	fact, err := target.openSubjectErasureFact(record)
	if err != nil {
		return pass, err
	}
	hash, err := hex.DecodeString(digest)
	if err != nil {
		return pass, errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := target.begin(ctx)
	if err != nil {
		return pass, err
	}
	defer rollbackReadmodelWork(tx)
	cursor, pending, err := target.lockedState(ctx, tx)
	if err != nil || cursor != expected || !bytes.Equal(pending, hash) {
		return pass, errRecoveryJournalEvidence
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, fact.Organization); err != nil {
		return pass, err
	}
	if err = lockRecoveryJournalErasurePrivacy(ctx, tx, fact.Organization); err != nil {
		return pass, err
	}
	present, err := historicalStoragePresent(ctx, tx)
	if err != nil {
		return pass, err
	}
	if !present {
		if store != nil {
			return pass, errHistoricalArtifactEvidence
		}
		pass.Exhausted = true
	} else {
		if store == nil || store.pool != target.pool || len(store.catalog) == 0 {
			return pass, errHistoricalArtifactEvidence
		}
		if err = lockHistoricalRecoveryRoots(ctx, tx); err != nil {
			return pass, err
		}
		if err = store.validateTx(ctx, tx); err != nil {
			return pass, err
		}
		// All accepted artifacts of this tenant had to be cancelled by the
		// staged decision. A running or available job signals a broken fence.
		var active bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ONLY public.historical_jobs WHERE organization_id=$1 AND state<>'cancelled')`, fact.Organization).Scan(&active); err != nil || active {
			return pass, errHistoricalArtifactEvidence
		}
		var job, actor string
		err = tx.QueryRow(ctx, `SELECT job_id::text,actor_id::text FROM ONLY public.historical_jobs
 WHERE organization_id=$1 AND state='cancelled' ORDER BY job_id LIMIT 1`, fact.Organization).Scan(&job, &actor)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			pass.Exhausted = true
		case err != nil:
			return pass, err
		default:
			if _, err = cleanupHistoricalJobTx(ctx, tx, fact.Organization, job, actor, false, true); err != nil {
				return pass, err
			}
			pass.Worked = true
		}
	}
	if pass.Exhausted {
		if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
			return recoveryErasureHistoryPass{}, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return recoveryErasureHistoryPass{}, err
	}
	return pass, nil
}
