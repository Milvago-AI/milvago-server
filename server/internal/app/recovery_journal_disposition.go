package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// The existing private table keeps its name for storage compatibility. General
// conditional evidence has an explicit format and can only be inserted by its
// owner, unlike the sender's legacy, non-permissive profile-only disposition.
type recoveryJournalStoredConditionalRejection struct {
	Conditional recoveryJournalConditionalRejection `json:"conditional"`
}

func (store *recoveryJournalIntentStore) verifyHistoricalConditionalRejection(event recoveryJournalEnvelope, wire []byte) error {
	if store.client == nil || len(wire) > recoveryJournalConditionalProofLimit+64 {
		return errRecoveryJournalEvidence
	}
	var packet recoveryJournalStoredConditionalRejection
	if decodeRecoveryJournalJSON(wire, &packet) != nil {
		return errRecoveryJournalEvidence
	}
	proof := packet.Conditional
	// Only an owner-verified insertion can create this immutable row. Historical
	// verification confirms that stored disposition, never a new network response
	// or current authority to apply a grant or open traffic.
	return verifyRecoveryJournalConditionalRejection(store.client.publicKeys[proof.SigningKey], proof.SigningKey, store.instance, proof.Challenge, event, proof, time.Unix(proof.Issued, 0))
}

func (store *recoveryJournalIntentStore) confirmSavedRejection(ctx context.Context, event recoveryJournalEnvelope) error {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := store.begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	var original, digest, evidence []byte
	var accepted bool
	err = tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(i.envelope) BETWEEN 2 AND 65536 THEN i.envelope END,i.record IS NOT NULL,
 CASE WHEN octet_length(r.envelope_hash)=32 THEN r.envelope_hash END,
 CASE WHEN octet_length(r.evidence) BETWEEN 2 AND 65536 THEN r.evidence END
 FROM public.recovery_journal_intents i JOIN public.recovery_journal_profile_rejections r USING(instance,event_id)
 WHERE i.instance=$1 AND i.event_id=$2 FOR SHARE OF i`, store.instance, event.EventID).Scan(&original, &accepted, &digest, &evidence)
	if err != nil {
		return err
	}
	wanted, _ := json.Marshal(event)
	if accepted || !bytes.Equal(original, wanted) {
		return errRecoveryJournalEvidence
	}
	if err = store.verifySavedProfileRejection(event, digest, evidence); err != nil {
		return err
	}
	// A prior commit may be locally visible after its replication acknowledgement
	// was lost. A read-only COMMIT would not reconfirm that disposition's WAL.
	if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (store *recoveryJournalIntentStore) resolveConditionalIntent(ctx context.Context, eventID string) (delivery recoveryJournalIntentDelivery, resultErr error) {
	if store == nil || store.sender || store.client == nil || store.client.instance != store.instance || !recoveryJournalHex(eventID, 32) {
		return delivery, errRecoveryJournalEvidence
	}
	var event recoveryJournalEnvelope
	var receipt, digest, evidence []byte
	var accepted, rejected bool
	err := func() error {
		read, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		tx, err := store.begin(read)
		if err != nil {
			return err
		}
		defer rollbackReadmodelWork(tx)
		var wire []byte
		err = tx.QueryRow(read, `SELECT CASE WHEN octet_length(i.envelope) BETWEEN 2 AND 65536 THEN i.envelope END,
 CASE WHEN octet_length(i.record) BETWEEN 2 AND 65536 THEN i.record END,i.record IS NOT NULL,
 CASE WHEN octet_length(r.envelope_hash)=32 THEN r.envelope_hash END,
 CASE WHEN octet_length(r.evidence) BETWEEN 2 AND 65536 THEN r.evidence END,r.event_id IS NOT NULL
 FROM public.recovery_journal_intents i LEFT JOIN public.recovery_journal_profile_rejections r USING(instance,event_id)
 WHERE i.instance=$1 AND i.event_id=$2`, store.instance, eventID).Scan(&wire, &receipt, &accepted, &digest, &evidence, &rejected)
		if err != nil {
			return err
		}
		if decodeRecoveryJournalJSON(wire, &event) != nil || !event.valid() || event.Instance != store.instance || event.EventID != eventID || event.ExpectedHash == "" || accepted && rejected || accepted && receipt == nil || rejected && (len(digest) != 32 || len(evidence) < 2) {
			return errRecoveryJournalEvidence
		}
		if _, err = openRecoveryJournalFact(store.decryptionKeys[event.KeyID], event); err != nil {
			return err
		}
		return nil
	}()
	if err != nil {
		return delivery, err
	}
	if rejected {
		if err = store.confirmSavedRejection(ctx, event); err != nil {
			return delivery, err
		}
		delivery.Rejected = true
		return delivery, nil
	}
	if accepted {
		var record recoveryJournalRecord
		if decodeRecoveryJournalJSON(receipt, &record) != nil {
			return delivery, errRecoveryJournalEvidence
		}
		if _, err = verifyRecoveryJournalRecord(store.client.publicKeys[record.SigningKey], record.SigningKey, store.instance, record.Sequence, record.Previous, record); err != nil {
			return delivery, err
		}
		wanted, _ := json.Marshal(event)
		actual, _ := json.Marshal(record.Envelope)
		if !bytes.Equal(wanted, actual) {
			return delivery, errRecoveryJournalEvidence
		}
		delivery.Record = record
		if err = store.saveReceipt(ctx, event, record); err != nil {
			return delivery, err
		}
		delivery.Saved = true
		return delivery, nil
	}
	// The read transaction and its authority locks have ended before TLS.
	record, proof, err := store.client.resolveConditional(ctx, event)
	if err != nil {
		return delivery, err
	}
	if record.Sequence != 0 {
		delivery.Record = record
		if err = store.saveReceipt(ctx, event, record); err != nil {
			return delivery, err
		}
		delivery.Saved = true
		return delivery, nil
	}
	if len(proof) == 0 {
		return delivery, errRecoveryJournalEvidence
	}
	if err = store.saveConditionalRejection(ctx, event, proof); err != nil {
		return delivery, err
	}
	delivery.Rejected = true
	return delivery, nil
}

func (store *recoveryJournalIntentStore) saveConditionalRejection(ctx context.Context, event recoveryJournalEnvelope, wire []byte) error {
	if store == nil || store.sender || store.client == nil || store.client.instance != store.instance || len(wire) > recoveryJournalConditionalProofLimit {
		return errRecoveryJournalEvidence
	}
	var proof recoveryJournalConditionalRejection
	if decodeRecoveryJournalJSON(wire, &proof) != nil {
		return errRecoveryJournalEvidence
	}
	if err := verifyRecoveryJournalConditionalRejection(store.client.publicKeys[store.client.signingKey], store.client.signingKey, store.instance, proof.Challenge, event, proof, time.Now()); err != nil {
		return err
	}
	if _, err := openRecoveryJournalFact(store.decryptionKeys[event.KeyID], event); err != nil {
		return err
	}
	evidence, err := json.Marshal(recoveryJournalStoredConditionalRejection{Conditional: proof})
	if err != nil || len(evidence) > recoveryJournalConditionalProofLimit+64 {
		return errRecoveryJournalEvidence
	}
	envelope, err := json.Marshal(event)
	if err != nil {
		return errRecoveryJournalEvidence
	}
	digest := sha256.Sum256(envelope)
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := store.begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	var original []byte
	var accepted bool
	if err = tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(envelope) BETWEEN 2 AND 65536 THEN envelope END,record IS NOT NULL FROM public.recovery_journal_intents WHERE instance=$1 AND event_id=$2 FOR UPDATE`, store.instance, event.EventID).Scan(&original, &accepted); err != nil {
		return err
	}
	if accepted || !bytes.Equal(original, envelope) {
		return errRecoveryJournalEvidence
	}
	var savedHash, saved []byte
	err = tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(envelope_hash)=32 THEN envelope_hash END,CASE WHEN octet_length(evidence) BETWEEN 2 AND 65536 THEN evidence END FROM public.recovery_journal_profile_rejections WHERE instance=$1 AND event_id=$2`, store.instance, event.EventID).Scan(&savedHash, &saved)
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err = tx.Exec(ctx, `INSERT INTO public.recovery_journal_profile_rejections(instance,event_id,envelope_hash,evidence) VALUES($1,$2,$3,$4)`, store.instance, event.EventID, digest[:], evidence); err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, `SELECT envelope_hash,evidence FROM public.recovery_journal_profile_rejections WHERE instance=$1 AND event_id=$2`, store.instance, event.EventID).Scan(&savedHash, &saved); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err = store.verifySavedProfileRejection(event, savedHash, saved); err != nil {
		return err
	}
	if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
