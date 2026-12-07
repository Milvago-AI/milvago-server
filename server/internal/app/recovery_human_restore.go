package app

import (
	"context"
	"encoding/hex"
	"time"

	"github.com/jackc/pgx/v5"
)

// This private target applies authenticated human authority but deliberately
// inherits the closed serving gate. Retirement, current identity and the global
// writer fence must be integrated before any restored authority may serve.
type recoveryHumanPostgresTarget struct{ *recoveryJournalPostgresTarget }

func (target *recoveryJournalPostgresTarget) humanReplayTarget() recoveryJournalReplayTarget {
	return &recoveryHumanPostgresTarget{target}
}

func (target *recoveryHumanPostgresTarget) prepareRecoveryHumanGenesis(ctx context.Context, head recoveryJournalHead, record recoveryJournalRecord) error {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := target.begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	cursor, err := target.cursor(ctx, tx)
	if err != nil {
		return err
	}
	if cursor.Sequence < head.GenesisSequence {
		rollbackReadmodelWork(tx)
		return target.recoveryJournalPostgresTarget.prepareRecoveryHumanGenesis(ctx, head, record)
	}
	if head.GenesisSequence == 0 || record.Sequence != head.GenesisSequence || record.Envelope.Kind != "human_genesis" {
		return errRecoveryJournalEvidence
	}
	if err := verifyRecoveryJournalHead(target.publicKeys[target.signingKey], target.signingKey, target.instance, head.Challenge, cursor.Sequence, cursor.Hash, head, time.Unix(head.Issued, 0)); err != nil {
		return err
	}
	digest, err := verifyRecoveryJournalRecord(target.publicKeys[record.SigningKey], record.SigningKey, target.instance, record.Sequence, record.Previous, record)
	if err != nil || digest != head.GenesisHash || (cursor.Sequence == record.Sequence && cursor.Hash != digest) {
		return errRecoveryJournalEvidence
	}
	fact, err := openRecoveryJournalFact(target.erasureKeys[record.Envelope.KeyID], record.Envelope)
	if err != nil {
		return err
	}
	manifest, err := recoveryHumanGenesisFromFact(fact)
	if err != nil {
		return err
	}
	if err := target.checkMembershipProfile(ctx, tx, &head); err != nil {
		return err
	}
	if err := target.checkAppliedHumanGenesis(ctx, tx, manifest, record, digest); err != nil {
		return err
	}
	var root string
	if err := tx.QueryRow(ctx, `SELECT organization_id::text FROM public.app_config WHERE singleton`).Scan(&root); err != nil || root != manifest.Root {
		return errRecoveryJournalEvidence
	}
	if err := confirmRecoveryJournalWAL(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (target *recoveryHumanPostgresTarget) applyRecovery(ctx context.Context, expected recoveryJournalReplayCursor, record recoveryJournalRecord, digest string, fact recoveryJournalFact) error {
	if record.Envelope.Kind != "human_genesis" {
		return target.recoveryJournalPostgresTarget.applyRecovery(ctx, expected, record, digest, fact)
	}
	if target.applyFact == nil || !recoveryJournalCheckpoint(expected.Sequence, expected.Hash) || !fact.valid("human_genesis") {
		return errRecoveryJournalEvidence
	}
	actual, err := verifyRecoveryJournalRecord(target.publicKeys[record.SigningKey], record.SigningKey, target.instance, expected.Sequence+1, expected.Hash, record)
	if err != nil || actual != digest {
		return errRecoveryJournalEvidence
	}
	opened, err := openRecoveryJournalFact(target.erasureKeys[record.Envelope.KeyID], record.Envelope)
	if err != nil || opened != fact {
		return errRecoveryJournalEvidence
	}
	manifest, err := recoveryHumanGenesisFromFact(opened)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	tx, err := target.begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	cursor, pending, err := target.lockedState(ctx, tx)
	if err != nil || cursor != expected || pending != nil {
		return errRecoveryJournalEvidence
	}
	_, savedHash, err := target.cachedHumanRecord(ctx, tx, -1)
	if err != nil || savedHash != digest {
		return errRecoveryJournalEvidence
	}
	var bound bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.recovery_human_genesis_binding WHERE instance=$1)`, target.instance).Scan(&bound); err != nil || bound {
		return errRecoveryJournalEvidence
	}
	if err := validateRecoveryMembershipEpoch(ctx, tx, manifest.Profile); err != nil {
		return err
	}
	graph, err := target.assembleHumanGenesis(ctx, tx, record, fact, manifest, expected)
	if err != nil {
		return err
	}
	if err := restoreRecoveryHumanGraph(ctx, tx, graph); err != nil {
		return err
	}
	if err := target.bindAppliedHumanGenesis(ctx, tx, manifest, record, digest); err != nil {
		return err
	}
	hash, err := hex.DecodeString(digest)
	if err != nil {
		return errRecoveryJournalEvidence
	}
	tag, err := tx.Exec(ctx, `UPDATE ONLY public.recovery_journal_checkpoint SET sequence=$3,record_hash=$4,identity_verified_at=NULL,head=NULL,updated_at=clock_timestamp()
 WHERE singleton AND instance=$1 AND boot=$2 AND blocked AND pending_erasure_hash IS NULL AND sequence=$5`, target.instance, target.boot, record.Sequence, hash, expected.Sequence)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errRecoveryJournalEvidence
	}
	return tx.Commit(ctx)
}

func (target *recoveryHumanPostgresTarget) assembleHumanGenesis(ctx context.Context, tx pgx.Tx, genesis recoveryJournalRecord, fact recoveryJournalFact, manifest recoveryHumanGenesisManifest, expected recoveryJournalReplayCursor) (recoveryHumanGraph, error) {
	var profileSequence uint64
	if err := tx.QueryRow(ctx, `SELECT sequence FROM public.recovery_membership_binding WHERE instance=$1 AND epoch=$2`, target.instance, manifest.Profile).Scan(&profileSequence); err != nil || profileSequence >= genesis.Sequence {
		return recoveryHumanGraph{}, errRecoveryJournalEvidence
	}
	chunks := make([]recoveryHumanGraphChunk, 0, manifest.Parts)
	defer func() {
		for _, chunk := range chunks {
			clear(chunk.Data)
		}
	}()
	sequences := make(map[uint64]bool, manifest.Parts)
	for start := 0; start < manifest.Parts; start += 32 {
		end := min(start+32, manifest.Parts)
		rows, err := tx.Query(ctx, `SELECT part,sequence,CASE WHEN octet_length(record) BETWEEN 2 AND 65536 THEN record END,record_hash
 FROM ONLY public.recovery_human_replay_cache WHERE instance=$1 AND part>=$2 AND part<$3 ORDER BY part LIMIT 32`, target.instance, start, end)
		if err != nil {
			return recoveryHumanGraph{}, err
		}
		for rows.Next() {
			var part int
			var sequence uint64
			var wire, hash []byte
			if err := rows.Scan(&part, &sequence, &wire, &hash); err != nil {
				rows.Close()
				return recoveryHumanGraph{}, err
			}
			var record recoveryJournalRecord
			if part != len(chunks) || decodeRecoveryJournalJSON(wire, &record) != nil {
				rows.Close()
				return recoveryHumanGraph{}, errRecoveryJournalEvidence
			}
			digest, err := verifyRecoveryJournalRecord(target.publicKeys[record.SigningKey], record.SigningKey, target.instance, sequence, record.Previous, record)
			if err != nil || digest != hex.EncodeToString(hash) || sequence <= profileSequence || sequence > expected.Sequence || sequences[sequence] || (sequence == expected.Sequence && digest != expected.Hash) || record.Envelope.Kind != "human_graph_chunk" {
				rows.Close()
				return recoveryHumanGraph{}, errRecoveryJournalEvidence
			}
			opened, err := openRecoveryJournalFact(target.erasureKeys[record.Envelope.KeyID], record.Envelope)
			if err != nil {
				rows.Close()
				return recoveryHumanGraph{}, err
			}
			chunk, err := recoveryHumanJournalChunkFromFact(opened)
			id, idErr := fact.genesisPartEventID(target.instance, part)
			if err != nil || idErr != nil || record.Envelope.EventID != id || opened.Organization != manifest.Root || chunk.Index != part || chunk.Profile != manifest.Profile || chunk.Hash != manifest.Hash || chunk.Total != manifest.Parts {
				rows.Close()
				return recoveryHumanGraph{}, errRecoveryJournalEvidence
			}
			sequences[sequence] = true
			chunks = append(chunks, chunk)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return recoveryHumanGraph{}, err
		}
		if len(chunks) != end {
			return recoveryHumanGraph{}, errRecoveryJournalEvidence
		}
	}
	graph, err := joinRecoveryHumanGraph(chunks)
	if err != nil {
		return recoveryHumanGraph{}, err
	}
	repeated, err := graph.genesisFact()
	if err != nil || repeated != fact {
		return recoveryHumanGraph{}, errRecoveryJournalEvidence
	}
	return graph, nil
}
