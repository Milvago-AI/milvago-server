package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

// Configured only by the dedicated owner controller before it starts work.
func (target *recoveryJournalPostgresTarget) setCurrentJournalSource(client *recoveryJournalClient) {
	target.currentSource = client
}

func (target *recoveryJournalPostgresTarget) currentJournalSource() (*recoveryJournalClient, error) {
	client := target.currentSource
	if client == nil || client.http == nil || client.instance != target.instance || client.signingKey != target.signingKey ||
		len(target.publicKeys[target.signingKey]) != ed25519.PublicKeySize || !bytes.Equal(target.publicKeys[target.signingKey], client.publicKeys[client.signingKey]) {
		return nil, errRecoveryJournalEvidence
	}
	return client, nil
}

func (target *recoveryJournalPostgresTarget) currentFactTransaction(ctx context.Context, record recoveryJournalRecord, digest string, fact recoveryJournalFact) (pgx.Tx, recoveryJournalReplayCursor, error) {
	tx, err := target.begin(ctx)
	if err != nil {
		return nil, recoveryJournalReplayCursor{}, err
	}
	fail := func(err error) (pgx.Tx, recoveryJournalReplayCursor, error) {
		rollbackReadmodelWork(tx)
		return nil, recoveryJournalReplayCursor{}, err
	}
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
	cursor, err := target.currentBootCursor(ctx, tx)
	if err != nil {
		return fail(err)
	}
	if err = target.requireCurrentIntent(ctx, tx, record, digest, fact); err != nil {
		return fail(err)
	}
	return tx, cursor, nil
}

func (target *recoveryJournalPostgresTarget) requireCurrentIntent(ctx context.Context, tx pgx.Tx, record recoveryJournalRecord, digest string, fact recoveryJournalFact) error {
	var err error
	// The sender can attach a first receipt but cannot create or replace the
	// immutable decision. Neither that privilege nor a historical signature alone
	// proves acceptance by the independent journal now.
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
	body, err := membershipRecoveryFunctionBody(recoveryJournalIntentsSQL, "$immutable$")
	if err != nil {
		return err
	}
	var known bool
	if err = tx.QueryRow(ctx, `SELECT prosrc=$1 FROM pg_catalog.pg_proc WHERE oid=pg_catalog.to_regprocedure('public.require_recovery_journal_intent_immutability()')`, body).Scan(&known); err != nil || !known {
		return errRecoveryJournalEvidence
	}
	var envelopeWire, recordWire []byte
	var hash, organization string
	var sequence uint64
	err = tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(envelope) BETWEEN 2 AND 65536 THEN envelope END,
 CASE WHEN octet_length(record) BETWEEN 2 AND 65536 THEN record END,
 CASE WHEN octet_length(record_hash)=32 THEN encode(record_hash,'hex') END,sequence,organization_id::text
 FROM ONLY public.recovery_journal_intents WHERE instance=$1 AND event_id=$2`, target.instance, record.Envelope.EventID).Scan(&envelopeWire, &recordWire, &hash, &sequence, &organization)
	if err != nil {
		return errRecoveryJournalEvidence
	}
	wantedEnvelope, err := json.Marshal(record.Envelope)
	if err != nil {
		return errRecoveryJournalEvidence
	}
	wantedRecord, err := json.Marshal(record)
	if err != nil || sequence != record.Sequence || hash != digest || organization != fact.Organization || !bytes.Equal(envelopeWire, wantedEnvelope) || !bytes.Equal(recordWire, wantedRecord) {
		return errRecoveryJournalEvidence
	}
	return nil
}
