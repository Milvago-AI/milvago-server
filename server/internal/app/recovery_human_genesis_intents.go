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

func recoveryHumanGenesisPartID(instance string, manifest recoveryHumanGenesisManifest, index int) string {
	sum := sha256.Sum256([]byte("milvago/recovery/human-genesis-fragment/v1\x00" + instance + "\x00" + manifest.Profile + "\x00" + manifest.Root + "\x00" + manifest.Hash + "\x00" + strconv.Itoa(manifest.Parts) + "\x00" + strconv.Itoa(index)))
	return hex.EncodeToString(sum[:16])
}

func (fact recoveryJournalFact) genesisPartEventID(instance string, index int) (string, error) {
	manifest, err := recoveryHumanGenesisFromFact(fact)
	if err != nil || !recoveryJournalHex(instance, 32) || index < 0 || index >= manifest.Parts {
		return "", errRecoveryJournalEvidence
	}
	return recoveryHumanGenesisPartID(instance, manifest, index), nil
}

// All human writers must already be fenced by the caller. This only stages a
// complete, durably accepted graph at its original predecessor. It cannot apply
// permissions, attest current identity, or release application traffic.
func (store *recoveryJournalIntentStore) stageHumanGenesis(ctx context.Context, eventID, boot string, fact recoveryJournalFact, expected recoveryJournalReplayCursor) (recoveryJournalEnvelope, error) {
	manifest, err := recoveryHumanGenesisFromFact(fact)
	if err != nil || store == nil || store.sender || store.client == nil || store.client.instance != store.instance || !recoveryJournalHex(eventID, 32) || !recoveryJournalHex(boot, 32) || expected.Sequence == 0 || !recoveryJournalCheckpoint(expected.Sequence, expected.Hash) {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	tx, initial, err := store.membershipBootstrapTx(ctx, fact.Organization, boot, fact.Profile)
	if err != nil {
		return recoveryJournalEnvelope{}, err
	}
	if err := store.checkHumanGenesisRoot(ctx, tx, fact.Organization); err != nil {
		rollbackReadmodelWork(tx)
		return recoveryJournalEnvelope{}, err
	}
	original, found, err := store.humanGenesisIntentInTx(ctx, tx, eventID, fact, expected)
	if err != nil {
		rollbackReadmodelWork(tx)
		return recoveryJournalEnvelope{}, err
	}
	if found {
		return finishHumanGenesisIntent(ctx, tx, original)
	}
	rollbackReadmodelWork(tx)
	if expected.Sequence < initial.cursor.Sequence {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}

	// No owner connection or transaction is retained across authenticated TLS.
	head, err := store.client.head(ctx, expected.Sequence, expected.Hash)
	if err != nil {
		return recoveryJournalEnvelope{}, err
	}
	if head.Sequence != expected.Sequence || head.Hash != expected.Hash {
		return recoveryJournalEnvelope{}, errRecoveryJournalHeadChanged
	}
	if head.GenesisSequence != 0 {
		return recoveryJournalEnvelope{}, errRecoveryJournalConflict
	}
	profile, found, err := store.client.membershipProfile(ctx, head)
	if err != nil || !found {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	bound, err := openRecoveryJournalFact(store.decryptionKeys[profile.Envelope.KeyID], profile.Envelope)
	if err != nil || profile.Envelope.Kind != "membership_profile" || bound.Profile != manifest.Profile || bound.Organization != manifest.Root {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	if initial.binding == nil && initial.cursor.Sequence >= profile.Sequence {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	if initial.binding != nil && (initial.binding.Sequence != head.ProfileSequence || initial.binding.Hash != head.ProfileHash) {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	if err := verifyRecoveryJournalHead(store.client.publicKeys[store.client.signingKey], store.client.signingKey, store.instance, head.Challenge, expected.Sequence, expected.Hash, head, time.Now()); err != nil {
		return recoveryJournalEnvelope{}, err
	}

	tx, current, err := store.membershipBootstrapTx(ctx, fact.Organization, boot, fact.Profile)
	if err != nil {
		return recoveryJournalEnvelope{}, err
	}
	defer rollbackReadmodelWork(tx)
	if current.cursor != initial.cursor || (current.binding == nil) != (initial.binding == nil) || (current.binding != nil && *current.binding != *initial.binding) {
		return recoveryJournalEnvelope{}, errRecoveryJournalHeadChanged
	}
	if err := store.checkHumanGenesisRoot(ctx, tx, fact.Organization); err != nil {
		return recoveryJournalEnvelope{}, err
	}
	if original, found, err := store.humanGenesisIntentInTx(ctx, tx, eventID, fact, expected); err != nil {
		return recoveryJournalEnvelope{}, err
	} else if found {
		return finishHumanGenesisIntent(ctx, tx, original)
	}
	if err := store.checkHumanGenesisParts(ctx, tx, fact, manifest, profile.Sequence, expected); err != nil {
		return recoveryJournalEnvelope{}, err
	}
	event, err := sealRecoveryJournalFact(store.decryptionKeys[store.keyID], recoveryJournalEnvelope{Version: 1, Instance: store.instance, EventID: eventID, KeyID: store.keyID, Kind: "human_genesis", ExpectedSequence: expected.Sequence, ExpectedHash: expected.Hash}, fact)
	if err != nil {
		return recoveryJournalEnvelope{}, err
	}
	wire, err := json.Marshal(event)
	if err != nil || len(wire) > recoveryJournalWireLimit {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	var persisted []byte
	if err := tx.QueryRow(ctx, `INSERT INTO public.recovery_journal_intents(instance,event_id,envelope,created_at,organization_id)
 VALUES($1,$2,$3,clock_timestamp(),$4) RETURNING envelope`, store.instance, eventID, wire, fact.Organization).Scan(&persisted); err != nil {
		return recoveryJournalEnvelope{}, err
	}
	if !bytes.Equal(wire, persisted) {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	return finishHumanGenesisIntent(ctx, tx, event)
}

func finishHumanGenesisIntent(ctx context.Context, tx pgx.Tx, event recoveryJournalEnvelope) (recoveryJournalEnvelope, error) {
	defer rollbackReadmodelWork(tx)
	if err := confirmRecoveryJournalWAL(ctx, tx); err != nil {
		return recoveryJournalEnvelope{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return recoveryJournalEnvelope{}, err
	}
	return event, nil
}

func (store *recoveryJournalIntentStore) checkHumanGenesisRoot(ctx context.Context, tx pgx.Tx, root string) error {
	var same bool
	if err := tx.QueryRow(ctx, `SELECT organization_id::text=$1
 AND NOT EXISTS(SELECT 1 FROM public.recovery_journal_checkpoint WHERE singleton AND pending_erasure_hash IS NOT NULL)
 FROM public.app_config WHERE singleton`, root).Scan(&same); err != nil || !same {
		return errRecoveryJournalEvidence
	}
	return nil
}

func (store *recoveryJournalIntentStore) humanGenesisIntentInTx(ctx context.Context, tx pgx.Tx, eventID string, fact recoveryJournalFact, expected recoveryJournalReplayCursor) (recoveryJournalEnvelope, bool, error) {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('milvago/recovery/intent/'||$1||'/'||$2,0))`, store.instance, eventID); err != nil {
		return recoveryJournalEnvelope{}, false, err
	}
	var wire []byte
	var organization string
	err := tx.QueryRow(ctx, `SELECT envelope,organization_id::text FROM public.recovery_journal_intents WHERE instance=$1 AND event_id=$2 FOR UPDATE`, store.instance, eventID).Scan(&wire, &organization)
	if errors.Is(err, pgx.ErrNoRows) {
		return recoveryJournalEnvelope{}, false, nil
	}
	if err != nil {
		return recoveryJournalEnvelope{}, false, err
	}
	var event recoveryJournalEnvelope
	if organization != fact.Organization || decodeRecoveryJournalJSON(wire, &event) != nil || !event.valid() || event.Instance != store.instance || event.EventID != eventID {
		return recoveryJournalEnvelope{}, false, errRecoveryJournalEvidence
	}
	original, err := openRecoveryJournalFact(store.decryptionKeys[event.KeyID], event)
	if err != nil {
		return recoveryJournalEnvelope{}, false, err
	}
	if event.Kind != "human_genesis" || original != fact || event.ExpectedSequence != expected.Sequence || event.ExpectedHash != expected.Hash {
		return recoveryJournalEnvelope{}, false, errRecoveryJournalConflict
	}
	return event, true, nil
}

func (store *recoveryJournalIntentStore) checkHumanGenesisParts(ctx context.Context, tx pgx.Tx, fact recoveryJournalFact, manifest recoveryHumanGenesisManifest, profileSequence uint64, expected recoveryJournalReplayCursor) error {
	chunks := make([]recoveryHumanGraphChunk, manifest.Parts)
	defer func() {
		for i := range chunks {
			clear(chunks[i].Data)
		}
	}()
	sequences := make(map[uint64]bool, manifest.Parts)
	// Small PK windows bound both transferred ciphertext and server-side work.
	for start := 0; start < manifest.Parts; start += 32 {
		end := min(start+32, manifest.Parts)
		ids := make([]string, 0, end-start)
		positions := make(map[string]int, end-start)
		for index := start; index < end; index++ {
			id := recoveryHumanGenesisPartID(store.instance, manifest, index)
			ids = append(ids, id)
			positions[id] = index
		}
		rows, err := tx.Query(ctx, `SELECT event_id,CASE WHEN octet_length(envelope) BETWEEN 2 AND 65536 THEN envelope END,
 CASE WHEN octet_length(record) BETWEEN 2 AND 65536 THEN record END
 FROM public.recovery_journal_intents WHERE instance=$1 AND event_id=ANY($2::text[]) AND organization_id=$3`, store.instance, ids, fact.Organization)
		if err != nil {
			return err
		}
		count := 0
		for rows.Next() {
			var id string
			var envelopeWire, recordWire []byte
			if err := rows.Scan(&id, &envelopeWire, &recordWire); err != nil {
				rows.Close()
				return err
			}
			index, ok := positions[id]
			if !ok {
				rows.Close()
				return errRecoveryJournalEvidence
			}
			delete(positions, id)
			var event recoveryJournalEnvelope
			var record recoveryJournalRecord
			if decodeRecoveryJournalJSON(envelopeWire, &event) != nil || !event.valid() || event.Instance != store.instance || event.EventID != id || event.Kind != "human_graph_chunk" || decodeRecoveryJournalJSON(recordWire, &record) != nil {
				rows.Close()
				return errRecoveryJournalEvidence
			}
			actual, err := json.Marshal(record.Envelope)
			if err != nil || !bytes.Equal(actual, envelopeWire) || record.Sequence <= profileSequence || record.Sequence > expected.Sequence || sequences[record.Sequence] {
				rows.Close()
				return errRecoveryJournalEvidence
			}
			digest, err := verifyRecoveryJournalRecord(store.client.publicKeys[record.SigningKey], record.SigningKey, store.instance, record.Sequence, record.Previous, record)
			if err != nil || (record.Sequence == expected.Sequence && digest != expected.Hash) {
				rows.Close()
				return errRecoveryJournalEvidence
			}
			opened, err := openRecoveryJournalFact(store.decryptionKeys[event.KeyID], event)
			if err != nil || opened.Organization != manifest.Root {
				rows.Close()
				return errRecoveryJournalEvidence
			}
			chunk, err := recoveryHumanJournalChunkFromFact(opened)
			if err != nil || chunk.Profile != manifest.Profile || chunk.Hash != manifest.Hash || chunk.Index != index || chunk.Total != manifest.Parts {
				rows.Close()
				return errRecoveryJournalEvidence
			}
			chunks[index] = chunk
			sequences[record.Sequence] = true
			count++
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if count != end-start || len(positions) != 0 {
			return errRecoveryJournalEvidence
		}
	}
	graph, err := joinRecoveryHumanGraph(chunks)
	if err != nil || graph.Root != manifest.Root || graph.Profile != manifest.Profile {
		return errRecoveryJournalEvidence
	}
	committed, err := graph.genesisFact()
	if err != nil || committed != fact {
		return errRecoveryJournalEvidence
	}
	return nil
}
