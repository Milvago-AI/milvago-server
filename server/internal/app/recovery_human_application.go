package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

func (target *recoveryJournalPostgresTarget) initializeHumanApplication(ctx context.Context) error {
	if target == nil {
		return errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tx, err := target.begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	cursor, pending, err := target.lockedState(ctx, tx)
	if err != nil || pending != nil {
		return errRecoveryJournalEvidence
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.recovery_journal_intents IN SHARE ROW EXCLUSIVE MODE NOWAIT;
 LOCK TABLE ONLY public.recovery_journal_profile_rejections IN ACCESS SHARE MODE NOWAIT`); err != nil {
		return err
	}
	if err = validateRecoveryJournalIntents(ctx, tx); err != nil {
		return err
	}
	if err = validateRecoveryJournalIntentChecks(ctx, tx); err != nil {
		return err
	}
	if err = validateRecoveryJournalProfileRejections(ctx, tx); err != nil {
		return err
	}
	if err = lockRecoveryHumanAuthority(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.recovery_human_authority_state,ONLY public.recovery_human_authority_outcomes IN SHARE ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return err
	}
	if err = validateRecoveryHumanAuthority(ctx, tx); err != nil {
		return err
	}
	if err = lockRecoveryHumanChanges(ctx, tx); err != nil {
		return err
	}
	if _, err = target.readHumanChanges(ctx, tx, cursor); err != nil {
		return err
	}
	present, err := recoveryHumanApplicationPresent(ctx, tx)
	if err != nil {
		return err
	}
	if !present {
		if _, err = tx.Exec(ctx, recoveryHumanApplicationSQL); err != nil {
			return err
		}
	}
	if err = validateRecoveryHumanAuthority(ctx, tx); err != nil {
		return err
	}
	if err = validateRecoveryHumanChanges(ctx, tx); err != nil {
		return err
	}
	if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type recoveryHumanApplicationTransaction struct {
	tx               pgx.Tx
	cursor           recoveryJournalReplayCursor
	state            recoveryHumanChangesState
	pending          recoveryHumanPendingState
	blocked, applied bool
}

func (target *recoveryJournalPostgresTarget) humanApplicationTransaction(ctx context.Context, record recoveryJournalRecord, digest string, fact recoveryJournalFact) (*recoveryHumanApplicationTransaction, error) {
	tx, err := target.begin(ctx)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*recoveryHumanApplicationTransaction, error) {
		rollbackReadmodelWork(tx)
		return nil, err
	}
	result := &recoveryHumanApplicationTransaction{tx: tx}
	if err = tx.QueryRow(ctx, `SELECT blocked FROM ONLY public.recovery_journal_checkpoint WHERE singleton AND instance=$1 AND boot=$2 FOR UPDATE`, target.instance, target.boot).Scan(&result.blocked); err != nil {
		return fail(err)
	}
	if result.blocked {
		cursor, pending, err := target.lockedState(ctx, tx)
		if err != nil || pending != nil {
			return fail(errRecoveryJournalEvidence)
		}
		result.cursor = cursor
	} else {
		present, err := recoveryBootAnchorPresent(ctx, tx)
		if err != nil || !present {
			return fail(errRecoveryBootProof)
		}
		if err = lockRecoveryBootAnchors(ctx, tx); err != nil {
			return fail(err)
		}
		if _, err = recoveryBootAnchorRuntimeRole(ctx, tx); err != nil {
			return fail(err)
		}
		result.cursor, err = target.currentBootCursor(ctx, tx)
		if err != nil {
			return fail(err)
		}
	}
	if err = target.requireCurrentIntent(ctx, tx, record, digest, fact); err != nil {
		return fail(err)
	}
	if err = lockRecoveryHumanAuthority(ctx, tx); err != nil {
		return fail(err)
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.recovery_human_authority_state,ONLY public.recovery_human_authority_outcomes IN SHARE ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return fail(err)
	}
	present, err := recoveryHumanApplicationPresent(ctx, tx)
	if err != nil || !present {
		return fail(errRecoveryJournalEvidence)
	}
	if err = validateRecoveryHumanAuthority(ctx, tx); err != nil {
		return fail(err)
	}
	if err = lockRecoveryHumanChanges(ctx, tx); err != nil {
		return fail(err)
	}
	result.state, err = target.readHumanChanges(ctx, tx, result.cursor)
	if err != nil {
		return fail(err)
	}
	result.pending, err = readRecoveryHumanPending(ctx, tx)
	if err != nil {
		return fail(err)
	}
	if result.pending.instance != target.instance || result.pending.profile != result.state.profile || fact.Profile != result.state.profile {
		return fail(errRecoveryJournalEvidence)
	}
	var empty bool
	if err = tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM ONLY public.recovery_human_authority_application)`).Scan(&empty); err != nil || !empty {
		return fail(errRecoveryJournalEvidence)
	}
	wire, err := json.Marshal(record.Envelope)
	if err != nil {
		return fail(err)
	}
	envelopeHash := sha256.Sum256(wire)
	var outcome, profile, boot string
	var savedEnvelope, savedEvidence []byte
	var revision int64
	err = tx.QueryRow(ctx, `SELECT outcome,profile::text,boot,revision,envelope_hash,evidence_hash FROM ONLY public.recovery_human_authority_outcomes WHERE instance=$1 AND event_id=$2`, target.instance, record.Envelope.EventID).Scan(&outcome, &profile, &boot, &revision, &savedEnvelope, &savedEvidence)
	if err == nil {
		if outcome != "applied" || profile != result.state.profile || !recoveryJournalHex(boot, 32) || boot == recoveryHumanPendingZeroBoot || revision < 0 || hex.EncodeToString(savedEvidence) != digest || !bytes.Equal(savedEnvelope, envelopeHash[:]) || result.cursor.Sequence < record.Sequence || result.state.sequence < record.Sequence || result.pending.event == record.Envelope.EventID {
			return fail(errRecoveryJournalEvidence)
		}
		result.applied = true
		return result, nil
	}
	if err != pgx.ErrNoRows {
		return fail(err)
	}
	if result.pending.event != record.Envelope.EventID || !bytes.Equal(result.pending.hash, envelopeHash[:]) || result.pending.pendingRevision != result.pending.revision || (!result.blocked && result.pending.boot != target.boot) || result.pending.revision == math.MaxInt64 || result.state.revision == math.MaxInt64 {
		return fail(errRecoveryJournalEvidence)
	}
	return result, nil
}

// This owner-only primitive resolves the durable pending slot, but does not
// authorize an actor, reconcile the IdP or enable the unfinished serving gate.
// The original receipt and local decision are retained unchanged on every retry.
func (target *recoveryJournalPostgresTarget) applyHumanAuthority(ctx context.Context, expected recoveryJournalReplayCursor, record recoveryJournalRecord, digest string, fact recoveryJournalFact) error {
	if target == nil || !recoveryJournalCheckpoint(expected.Sequence, expected.Hash) || !fact.valid(record.Envelope.Kind) {
		return errRecoveryJournalEvidence
	}
	if record.Envelope.Kind != "human_change" && record.Envelope.Kind != "revoke_identity" {
		return errRecoveryJournalFactPending
	}
	actual, err := verifyRecoveryJournalRecord(target.publicKeys[record.SigningKey], record.SigningKey, target.instance, expected.Sequence+1, expected.Hash, record)
	if err != nil || actual != digest {
		return errRecoveryJournalEvidence
	}
	opened, err := openRecoveryJournalFact(target.erasureKeys[record.Envelope.KeyID], record.Envelope)
	if err != nil || opened != fact {
		return errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	attempt, err := target.humanApplicationTransaction(ctx, record, digest, fact)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(attempt.tx)
	if attempt.applied {
		if err = confirmRecoveryJournalWAL(ctx, attempt.tx); err != nil {
			return err
		}
		return attempt.tx.Commit(ctx)
	}
	if attempt.cursor != expected {
		return errRecoveryJournalEvidence
	}
	if err = attempt.tx.Rollback(ctx); err != nil {
		return err
	}
	source, err := target.currentJournalSource()
	if err != nil {
		return err
	}
	proof, err := source.acceptedProof(ctx, record, digest)
	if err != nil {
		return err
	}
	attempt, err = target.humanApplicationTransaction(ctx, record, digest, fact)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(attempt.tx)
	if err = verifyRecoveryJournalAcceptance(target.publicKeys[target.signingKey], target.signingKey, proof.Request, proof, time.Now()); err != nil {
		return err
	}
	if attempt.applied {
		if err = confirmRecoveryJournalWAL(ctx, attempt.tx); err != nil {
			return err
		}
		return attempt.tx.Commit(ctx)
	}
	if attempt.cursor != expected {
		return errRecoveryJournalEvidence
	}
	tx := attempt.tx
	if err = validateRecoveryHumanDeltaRelations(ctx, tx, true); err != nil {
		return err
	}
	before, err := readRecoveryHumanGraph(ctx, tx)
	if err != nil {
		return err
	}
	graphHash, err := before.humanDeltaStateHash()
	if err != nil || graphHash != attempt.state.graphHash || before.Profile != attempt.state.profile || before.Root != attempt.state.root {
		return errRecoveryJournalEvidence
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.recovery_human_authority_application(instance,boot,event_id,sequence,record_hash,transaction_id) VALUES($1,$2,$3,$4,decode($5,'hex'),pg_current_xact_id())`, target.instance, target.boot, record.Envelope.EventID, record.Sequence, digest); err != nil {
		return err
	}
	if err = target.applyHumanRecordRows(ctx, tx, record, digest, fact, attempt.state, before); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE ONLY public.recovery_journal_checkpoint SET sequence=$3,record_hash=decode($4,'hex'),
 head=CASE WHEN blocked THEN NULL ELSE head END,identity_verified_at=CASE WHEN blocked THEN NULL ELSE identity_verified_at END,
 updated_at=greatest(updated_at,clock_timestamp()) WHERE singleton AND instance=$1 AND boot=$2 AND blocked=$5 AND pending_erasure_hash IS NULL AND sequence=$6 AND record_hash=decode($7,'hex')`, target.instance, target.boot, record.Sequence, digest, attempt.blocked, expected.Sequence, expected.Hash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errRecoveryJournalEvidence
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.recovery_human_authority_outcomes(instance,event_id,profile,boot,revision,outcome,envelope_hash,evidence_hash) VALUES($1,$2,$3,$4,$5,'applied',$6,decode($7,'hex'))`, target.instance, record.Envelope.EventID, attempt.pending.profile, attempt.pending.boot, attempt.pending.revision, attempt.pending.hash, digest); err != nil {
		return err
	}
	tag, err = tx.Exec(ctx, `UPDATE ONLY public.recovery_human_authority_state SET revision=revision+1,pending_event=NULL,pending_hash=NULL,pending_revision=NULL,pending_boot=NULL WHERE singleton AND instance=$1 AND pending_event=$2 AND revision=$3`, target.instance, record.Envelope.EventID, attempt.pending.revision)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errRecoveryJournalEvidence
	}
	tag, err = tx.Exec(ctx, `DELETE FROM ONLY public.recovery_human_authority_application WHERE instance=$1 AND event_id=$2 AND transaction_id=pg_current_xact_id()`, target.instance, record.Envelope.EventID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errRecoveryJournalEvidence
	}
	if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Carry the authenticated replay source on a per-call copy. Concurrent replay
// attempts must not mutate the configured controller or another caller's client.
func (target *recoveryJournalPostgresTarget) applyRecoveryFromSource(ctx context.Context, source *recoveryJournalClient, expected recoveryJournalReplayCursor, record recoveryJournalRecord, digest string, fact recoveryJournalFact) error {
	if target == nil {
		return errRecoveryJournalEvidence
	}
	scoped := *target
	scoped.currentSource = source
	return scoped.applyRecovery(ctx, expected, record, digest, fact)
}
