package app

import "encoding/json"

// Fragments are transport data. They never apply a grant or attest a complete
// graph; a separate authenticated genesis and current identity are still needed.
func validRecoveryHumanJournalChunk(chunk recoveryHumanGraphChunk) bool {
	maximum := recoveryHumanGraphWireLimit / recoveryHumanGraphChunkBytes
	return chunk.Version == 1 && recoveryHumanUUID(chunk.Profile) && recoveryJournalHex(chunk.Hash, 64) &&
		chunk.Total > 0 && chunk.Total <= maximum && chunk.Index >= 0 && chunk.Index < chunk.Total &&
		len(chunk.Data) > 0 && len(chunk.Data) <= recoveryHumanGraphChunkBytes &&
		(chunk.Index == chunk.Total-1 || len(chunk.Data) == recoveryHumanGraphChunkBytes)
}

func (chunk recoveryHumanGraphChunk) recoveryFact(root string) (recoveryJournalFact, error) {
	if !recoveryHumanUUID(root) || !validRecoveryHumanJournalChunk(chunk) {
		return recoveryJournalFact{}, errRecoveryJournalEvidence
	}
	wire, err := json.Marshal(chunk)
	if err != nil {
		return recoveryJournalFact{}, errRecoveryJournalEvidence
	}
	defer clear(wire)
	fact := recoveryJournalFact{Version: 1, Organization: root, TargetType: "human_graph_chunk", Profile: chunk.Profile, GraphPart: string(wire)}
	plaintext, err := json.Marshal(fact)
	defer clear(plaintext)
	if err != nil || len(plaintext) > recoveryJournalPayloadLimit {
		return recoveryJournalFact{}, errRecoveryJournalEvidence
	}
	return fact, nil
}

func recoveryHumanJournalChunkFromFact(fact recoveryJournalFact) (recoveryHumanGraphChunk, error) {
	if fact.Version != recoveryJournalVersion || !recoveryHumanUUID(fact.Organization) || fact.TargetType != "human_graph_chunk" ||
		fact.Target != "" || fact.FloorMicros != 0 || fact.Cutover != "" || fact.GraphCommit != "" || len(fact.GraphPart) < 2 || len(fact.GraphPart) > recoveryJournalPayloadLimit {
		return recoveryHumanGraphChunk{}, errRecoveryJournalEvidence
	}
	var chunk recoveryHumanGraphChunk
	if decodeRecoveryJournalJSON([]byte(fact.GraphPart), &chunk) != nil || !validRecoveryHumanJournalChunk(chunk) || fact.Profile != chunk.Profile {
		return recoveryHumanGraphChunk{}, errRecoveryJournalEvidence
	}
	return chunk, nil
}
