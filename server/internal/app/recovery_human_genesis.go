package app

import "encoding/json"

const recoveryHumanGenesisWireLimit = 1024

func recoveryJournalGenesisCheckpoint(profile, genesis recoveryJournalReplayCursor, through uint64, hash string) bool {
	if genesis.Sequence == 0 {
		return genesis.Hash == ""
	}
	return profile.Sequence > 0 && genesis.Sequence > profile.Sequence && recoveryJournalProfileCheckpoint(genesis.Sequence, genesis.Hash, through, hash)
}

// This binds a complete canonical graph, but is not a current-identity proof.
// Replay must verify every fragment and apply the graph with its checkpoint.
type recoveryHumanGenesisManifest struct {
	Version int    `json:"v"`
	Edition string `json:"edition"`
	Profile string `json:"profile"`
	Root    string `json:"root"`
	Hash    string `json:"hash"`
	Parts   int    `json:"parts"`
}

func (graph recoveryHumanGraph) genesisFact() (recoveryJournalFact, error) {
	wire, err := encodeRecoveryHumanGraph(graph)
	if err != nil {
		return recoveryJournalFact{}, err
	}
	defer clear(wire)
	manifest := recoveryHumanGenesisManifest{Version: 1, Edition: Edition, Profile: graph.Profile, Root: graph.Root, Hash: recoveryHumanGraphDigest(wire), Parts: (len(wire) + recoveryHumanGraphChunkBytes - 1) / recoveryHumanGraphChunkBytes}
	body, err := json.Marshal(manifest)
	if err != nil || len(body) > recoveryHumanGenesisWireLimit {
		clear(body)
		return recoveryJournalFact{}, errRecoveryJournalEvidence
	}
	defer clear(body)
	return recoveryJournalFact{Version: recoveryJournalVersion, Organization: graph.Root, TargetType: "human_genesis", Profile: graph.Profile, GraphCommit: string(body)}, nil
}

func recoveryHumanGenesisFromFact(fact recoveryJournalFact) (recoveryHumanGenesisManifest, error) {
	if fact.Version != recoveryJournalVersion || !recoveryHumanUUID(fact.Organization) || fact.TargetType != "human_genesis" || fact.Target != "" || fact.FloorMicros != 0 || fact.Cutover != "" || fact.GraphPart != "" || len(fact.GraphCommit) < 2 || len(fact.GraphCommit) > recoveryHumanGenesisWireLimit {
		return recoveryHumanGenesisManifest{}, errRecoveryJournalEvidence
	}
	var manifest recoveryHumanGenesisManifest
	if decodeRecoveryJournalJSON([]byte(fact.GraphCommit), &manifest) != nil || manifest.Version != 1 || manifest.Edition != Edition || !recoveryHumanUUID(manifest.Root) || !recoveryHumanUUID(manifest.Profile) || manifest.Root != fact.Organization || manifest.Profile != fact.Profile || !recoveryJournalHex(manifest.Hash, 64) || manifest.Parts < 1 || manifest.Parts > recoveryHumanGraphWireLimit/recoveryHumanGraphChunkBytes {
		return recoveryHumanGenesisManifest{}, errRecoveryJournalEvidence
	}
	return manifest, nil
}
