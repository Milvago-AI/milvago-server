package app

import (
	"encoding/json"
	"strings"
)

// Identifiers and floors stay inside the instance-encrypted payload. The journal
// service can authenticate the opaque envelope without receiving these fields.
type recoveryJournalFact struct {
	Version              int    `json:"v"`
	Organization         string `json:"organization"`
	TargetType           string `json:"target_type"`
	Target               string `json:"target,omitempty"`
	FloorMicros          int64  `json:"floor_us,omitempty"`
	Cutover              string `json:"cutover,omitempty"`
	Profile              string `json:"profile,omitempty"`
	GraphPart            string `json:"graph_part,omitempty"`
	GraphCommit          string `json:"graph_commit,omitempty"`
	MembershipGeneration string `json:"membership_generation,omitempty"`
	HumanChange          string `json:"human_change,omitempty"`
}

func recoveryJournalUUID(value string) bool {
	return len(value) == 36 && strings.ToLower(value) == value && uuidPattern.MatchString(value)
}

func (fact recoveryJournalFact) valid(kind string) bool {
	membership := kind == "revoke_identity" && fact.TargetType == "membership"
	if (kind != "human_change" && fact.HumanChange != "") || (!membership && fact.MembershipGeneration != "") || fact.Version != recoveryJournalVersion || !recoveryJournalUUID(fact.Organization) || (kind != "membership_profile" && kind != "human_graph_chunk" && kind != "human_genesis" && kind != "human_change" && !membership && fact.Profile != "") || (kind != "human_graph_chunk" && fact.GraphPart != "") || (kind != "human_genesis" && fact.GraphCommit != "") {
		return false
	}
	hasFloor := fact.FloorMicros > 0 && fact.FloorMicros <= 253402300799999999
	switch kind {
	case "human_change":
		_, err := recoveryHumanChangeFromFact(fact)
		return err == nil
	case "human_genesis":
		_, err := recoveryHumanGenesisFromFact(fact)
		return err == nil
	case "human_graph_chunk":
		_, err := recoveryHumanJournalChunkFromFact(fact)
		return err == nil
	case "membership_profile":
		return fact.TargetType == "membership_protocol" && fact.Target == "" && recoveryJournalUUID(fact.Profile) && fact.Profile != "00000000-0000-0000-0000-000000000000" && fact.FloorMicros == 0 && fact.Cutover == ""
	case "erase_subject":
		return fact.TargetType == "subject" && recoveryJournalUUID(fact.Target) && fact.FloorMicros == 0 && fact.Cutover == ""
	case "retention_floor":
		return (fact.TargetType == "business" || fact.TargetType == "identity") && fact.Target == "" && hasFloor && fact.Cutover == ""
	case "revoke_identity":
		if membership {
			return recoveryJournalUUID(fact.Target) && recoveryJournalUUID(fact.Profile) && recoveryJournalUUID(fact.MembershipGeneration) && fact.FloorMicros == 0 && fact.Cutover == ""
		}
		return (fact.TargetType == "device" || fact.TargetType == "api_key" || fact.TargetType == "account") && recoveryJournalUUID(fact.Target) && fact.FloorMicros == 0 && fact.Cutover == ""
	case "admission_floor":
		return fact.TargetType == "telemetry" && fact.Target == "" && hasFloor && fact.Cutover == ""
	case "receipt_cutover":
		return fact.TargetType == "uuidv7" && fact.Target == "" && hasFloor && recoveryJournalUUID(fact.Cutover) && fact.Cutover[14] == '7'
	default:
		return false
	}
}

func sealRecoveryJournalFact(master []byte, event recoveryJournalEnvelope, fact recoveryJournalFact) (recoveryJournalEnvelope, error) {
	if !fact.valid(event.Kind) {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	plaintext, err := json.Marshal(fact)
	if err != nil {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	defer clear(plaintext)
	return sealRecoveryJournalEvent(master, event, plaintext)
}

func openRecoveryJournalFact(master []byte, event recoveryJournalEnvelope) (recoveryJournalFact, error) {
	plaintext, err := openRecoveryJournalEvent(master, event)
	if err != nil {
		return recoveryJournalFact{}, err
	}
	defer clear(plaintext)
	var fact recoveryJournalFact
	if decodeRecoveryJournalJSON(plaintext, &fact) != nil || !fact.valid(event.Kind) {
		return recoveryJournalFact{}, errRecoveryJournalEvidence
	}
	return fact, nil
}
