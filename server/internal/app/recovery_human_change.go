package app

import "encoding/json"

// This carries bounded data and its exact pre-state. The producer still owns
// fresh authorization and a durable pending fence; a receipt is not a grant.
func (delta recoveryHumanDelta) recoveryFact() (recoveryJournalFact, error) {
	if len(delta.Changes) > recoveryHumanDeltaChanges {
		return recoveryJournalFact{}, errRecoveryJournalEvidence
	}
	for _, change := range delta.Changes {
		if change.Role != nil && len(change.Role.Permissions) > recoveryJournalPayloadLimit/3 {
			return recoveryJournalFact{}, errRecoveryJournalEvidence
		}
	}
	canonical, err := canonicalRecoveryHumanDelta(delta)
	if err != nil {
		return recoveryJournalFact{}, err
	}
	body, err := json.Marshal(canonical)
	if err != nil {
		return recoveryJournalFact{}, errRecoveryJournalEvidence
	}
	defer clear(body)
	if !boundedHumanDeltaJSON(body) {
		return recoveryJournalFact{}, errRecoveryJournalEvidence
	}
	fact := recoveryJournalFact{Version: 1, Organization: canonical.Organization, TargetType: "human_authority", Profile: canonical.Profile, HumanChange: string(body)}
	// Escaping the embedded JSON can exceed the encryption budget even when
	// the delta itself fits. Check the actual outer representation, not a guess.
	wire, err := json.Marshal(fact)
	defer clear(wire)
	if err != nil || len(wire) > recoveryJournalPayloadLimit {
		return recoveryJournalFact{}, errRecoveryJournalEvidence
	}
	return fact, nil
}

func recoveryHumanChangeFromFact(fact recoveryJournalFact) (recoveryHumanDelta, error) {
	if fact.Version != 1 || fact.TargetType != "human_authority" || fact.Target != "" || fact.FloorMicros != 0 || fact.Cutover != "" || fact.GraphPart != "" || fact.GraphCommit != "" || fact.MembershipGeneration != "" || !recoveryHumanUUID(fact.Profile) || !recoveryHumanUUID(fact.Organization) || len(fact.HumanChange) > recoveryJournalPayloadLimit {
		return recoveryHumanDelta{}, errRecoveryJournalEvidence
	}
	body := []byte(fact.HumanChange)
	defer clear(body)
	delta, err := decodeRecoveryHumanDelta(body)
	if err != nil || delta.Profile != fact.Profile || delta.Organization != fact.Organization {
		return recoveryHumanDelta{}, errRecoveryJournalEvidence
	}
	wire, err := json.Marshal(fact)
	defer clear(wire)
	if err != nil || len(wire) > recoveryJournalPayloadLimit {
		return recoveryHumanDelta{}, errRecoveryJournalEvidence
	}
	return delta, nil
}
