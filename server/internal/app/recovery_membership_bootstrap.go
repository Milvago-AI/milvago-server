package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

type recoveryMembershipBootstrapState struct {
	epoch   string
	boot    string
	cursor  recoveryJournalReplayCursor
	binding *recoveryJournalReplayCursor
}

// The installation/recovery caller must fence all serving processes separately.
// This controller binds only the immutable generation profile. It neither replays
// history nor attests current human authority, and never opens application traffic.
func (store *recoveryJournalIntentStore) bindMembershipProfile(ctx context.Context, organization string) (recoveryJournalRecord, error) {
	if store == nil || store.sender || store.client == nil || store.client.instance != store.instance || !recoveryJournalUUID(organization) {
		return recoveryJournalRecord{}, errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	initial, err := store.readMembershipBootstrapState(ctx, organization, "", "")
	if err != nil {
		return recoveryJournalRecord{}, err
	}
	for range 3 {
		current, err := store.readMembershipBootstrapState(ctx, organization, initial.boot, initial.epoch)
		if err != nil {
			return recoveryJournalRecord{}, err
		}
		head, err := store.client.head(ctx, current.cursor.Sequence, current.cursor.Hash)
		if err != nil {
			return recoveryJournalRecord{}, err
		}
		record, found, err := store.client.membershipProfile(ctx, head)
		if err != nil {
			return recoveryJournalRecord{}, err
		}
		if found {
			return store.finishMembershipBootstrap(ctx, organization, initial, record)
		}
		if current.binding != nil {
			return recoveryJournalRecord{}, errRecoveryJournalEvidence
		}
		event, err := store.stageMembershipBootstrap(ctx, organization, initial, head)
		if err != nil {
			return recoveryJournalRecord{}, err
		}
		delivery, err := store.send(ctx, event.EventID)
		if err != nil {
			return recoveryJournalRecord{}, err
		}
		if delivery.Saved {
			return store.finishMembershipBootstrap(ctx, organization, initial, delivery.Record)
		}
		// Only a verified, persisted negative proof permits another decision. The
		// old ciphertext/ID remains immutable; no permissive fact uses this loop.
		if !delivery.Rejected {
			return recoveryJournalRecord{}, errRecoveryJournalEvidence
		}
	}
	return recoveryJournalRecord{}, errRecoveryJournalHeadChanged
}

func recoveryMembershipBootstrapEventID(instance, epoch string, head recoveryJournalHead) string {
	digest := sha256.Sum256([]byte("milvago/recovery/membership-profile-intent/v1\x00" + instance + "\x00" + epoch + "\x00" + strconv.FormatUint(head.Sequence, 10) + "\x00" + head.Hash))
	return hex.EncodeToString(digest[:16])
}

func (store *recoveryJournalIntentStore) membershipBootstrapTx(ctx context.Context, organization, boot, epoch string) (pgx.Tx, recoveryMembershipBootstrapState, error) {
	var state recoveryMembershipBootstrapState
	tx, err := store.begin(ctx)
	if err != nil {
		return nil, state, err
	}
	fail := func(err error) (pgx.Tx, recoveryMembershipBootstrapState, error) {
		rollbackReadmodelWork(tx)
		return nil, recoveryMembershipBootstrapState{}, err
	}
	if err := validateRecoveryJournalCheckpoint(ctx, tx); err != nil {
		return fail(err)
	}
	if err := validateRecoveryJournalCheckpointChecks(ctx, tx); err != nil {
		return fail(err)
	}
	if err := validateRecoveryMembershipBinding(ctx, tx); err != nil {
		return fail(err)
	}
	if err := validateMembershipRecoveryProfile(ctx, tx); err != nil {
		return fail(err)
	}
	if err := validateMembershipRecoveryGenerationGuard(ctx, tx); err != nil {
		return fail(err)
	}
	var sequence uint64
	var hash []byte
	var fenced bool
	if err := tx.QueryRow(ctx, `SELECT boot,sequence,record_hash,blocked AND identity_verified_at IS NULL AND head IS NULL
 AND NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='public.recovery_journal_checkpoint'::regclass AND NOT(convalidated AND conenforced))
 FROM public.recovery_journal_checkpoint WHERE singleton AND instance=$1 FOR UPDATE`, store.instance).Scan(&state.boot, &sequence, &hash, &fenced); err != nil {
		return fail(err)
	}
	if !fenced || !recoveryJournalHex(state.boot, 32) || (boot != "" && state.boot != boot) {
		return fail(errRecoveryJournalEvidence)
	}
	state.cursor, err = scanRecoveryJournalCursor(sequence, hash)
	if err != nil {
		return fail(err)
	}
	if err := tx.QueryRow(ctx, `SELECT epoch::text FROM public.membership_recovery_profile WHERE singleton`).Scan(&state.epoch); err != nil {
		return fail(err)
	}
	if !recoveryJournalUUID(state.epoch) || epoch != "" && state.epoch != epoch {
		return fail(errRecoveryJournalEvidence)
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.organizations WHERE id=$1)`, organization).Scan(&exists); err != nil || !exists {
		return fail(errRecoveryJournalEvidence)
	}
	var boundEpoch string
	var boundSequence uint64
	var boundHash []byte
	err = tx.QueryRow(ctx, `SELECT epoch::text,sequence,record_hash FROM public.recovery_membership_binding WHERE instance=$1`, store.instance).Scan(&boundEpoch, &boundSequence, &boundHash)
	if !errors.Is(err, pgx.ErrNoRows) {
		if err != nil {
			return fail(err)
		}
		cursor, err := scanRecoveryJournalCursor(boundSequence, boundHash)
		if err != nil || boundSequence == 0 || boundSequence > state.cursor.Sequence || boundEpoch != state.epoch {
			return fail(errRecoveryJournalEvidence)
		}
		state.binding = &cursor
	}
	return tx, state, nil
}

func (store *recoveryJournalIntentStore) readMembershipBootstrapState(ctx context.Context, organization, boot, epoch string) (recoveryMembershipBootstrapState, error) {
	tx, state, err := store.membershipBootstrapTx(ctx, organization, boot, epoch)
	if err != nil {
		return state, err
	}
	rollbackReadmodelWork(tx)
	return state, nil
}

func (store *recoveryJournalIntentStore) stageMembershipBootstrap(ctx context.Context, organization string, initial recoveryMembershipBootstrapState, head recoveryJournalHead) (recoveryJournalEnvelope, error) {
	// The signed head was freshly challenged above. The immutable negative-proof
	// loop, not a rebase of an old ID, handles a head advancing during this commit.
	if err := verifyRecoveryJournalHead(store.client.publicKeys[store.client.signingKey], store.client.signingKey, store.instance, head.Challenge,
		initial.cursor.Sequence, initial.cursor.Hash, head, time.Now()); err != nil || head.ProfileSequence != 0 {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	tx, state, err := store.membershipBootstrapTx(ctx, organization, initial.boot, initial.epoch)
	if err != nil {
		return recoveryJournalEnvelope{}, err
	}
	defer rollbackReadmodelWork(tx)
	if state.binding != nil || state.cursor.Sequence > head.Sequence || state.cursor.Sequence == head.Sequence && state.cursor.Hash != head.Hash {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	id := recoveryMembershipBootstrapEventID(store.instance, state.epoch, head)
	fact := recoveryJournalFact{Version: 1, Organization: organization, TargetType: "membership_protocol", Profile: state.epoch}
	var saved []byte
	var originalOrganization string
	err = tx.QueryRow(ctx, `SELECT envelope,organization_id::text FROM public.recovery_journal_intents WHERE instance=$1 AND event_id=$2 FOR UPDATE`, store.instance, id).Scan(&saved, &originalOrganization)
	if err == nil {
		var event recoveryJournalEnvelope
		if decodeRecoveryJournalJSON(saved, &event) != nil || !event.valid() || event.Instance != store.instance || event.EventID != id {
			return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
		}
		opened, err := openRecoveryJournalFact(store.decryptionKeys[event.KeyID], event)
		if err != nil {
			return recoveryJournalEnvelope{}, err
		}
		if originalOrganization != organization || event.Kind != "membership_profile" || opened != fact || event.ExpectedSequence != head.Sequence || event.ExpectedHash != head.Hash {
			return recoveryJournalEnvelope{}, errRecoveryJournalConflict
		}
		if err := tx.Commit(ctx); err != nil {
			return recoveryJournalEnvelope{}, err
		}
		return event, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return recoveryJournalEnvelope{}, err
	}
	event, err := sealRecoveryJournalFact(store.decryptionKeys[store.keyID], recoveryJournalEnvelope{Version: 1, Instance: store.instance, EventID: id,
		KeyID: store.keyID, Kind: "membership_profile", ExpectedSequence: head.Sequence, ExpectedHash: head.Hash}, fact)
	if err != nil {
		return recoveryJournalEnvelope{}, err
	}
	wire, err := json.Marshal(event)
	if err != nil || len(wire) > recoveryJournalWireLimit {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	var persisted []byte
	if err := tx.QueryRow(ctx, `INSERT INTO public.recovery_journal_intents(instance,event_id,envelope,created_at,organization_id)
 VALUES($1,$2,$3,clock_timestamp(),$4) RETURNING envelope`, store.instance, id, wire, organization).Scan(&persisted); err != nil {
		return recoveryJournalEnvelope{}, err
	}
	if !bytes.Equal(persisted, wire) {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	if err := tx.Commit(ctx); err != nil {
		return recoveryJournalEnvelope{}, err
	}
	return event, nil
}

func (store *recoveryJournalIntentStore) finishMembershipBootstrap(ctx context.Context, organization string, initial recoveryMembershipBootstrapState, record recoveryJournalRecord) (recoveryJournalRecord, error) {
	hash, err := verifyRecoveryJournalRecord(store.client.publicKeys[record.SigningKey], record.SigningKey, store.instance, record.Sequence, record.Previous, record)
	if err != nil || record.Envelope.Kind != "membership_profile" {
		return recoveryJournalRecord{}, errRecoveryJournalEvidence
	}
	fact, err := openRecoveryJournalFact(store.decryptionKeys[record.Envelope.KeyID], record.Envelope)
	if err != nil || fact.Profile != initial.epoch {
		return recoveryJournalRecord{}, errRecoveryJournalEvidence
	}
	check := func() (bool, error) {
		tx, state, err := store.membershipBootstrapTx(ctx, organization, initial.boot, initial.epoch)
		if err != nil {
			return false, err
		}
		defer rollbackReadmodelWork(tx)
		if state.binding != nil {
			if state.binding.Sequence != record.Sequence || state.binding.Hash != hash {
				return false, errRecoveryJournalEvidence
			}
		} else if state.cursor.Sequence >= record.Sequence {
			return false, errRecoveryJournalEvidence
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.recovery_journal_intents WHERE instance=$1 AND event_id=$2)`, store.instance, record.Envelope.EventID).Scan(&exists); err != nil {
			return false, err
		}
		return exists, nil
	}
	exists, err := check()
	if err != nil {
		return recoveryJournalRecord{}, err
	}
	// A backup may precede the accepted intent. Replay will create the binding;
	// never invent or rewrite an outbox row merely to claim local acceptance.
	if exists {
		if err := store.saveReceipt(ctx, record.Envelope, record); err != nil {
			return recoveryJournalRecord{}, err
		}
	}
	if _, err := check(); err != nil {
		return recoveryJournalRecord{}, err
	}
	return record, nil
}
