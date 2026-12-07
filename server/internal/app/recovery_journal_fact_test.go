package app

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestRecoveryJournalFactTypedEncryptedOperationsRejectCrossKindFields(t *testing.T) {
	master := bytes.Repeat([]byte{23}, 32)
	const org = "11111111-1111-4111-8111-111111111111"
	const target = "22222222-2222-4222-8222-222222222222"
	for _, spec := range []struct {
		kind string
		fact recoveryJournalFact
	}{
		{"erase_subject", recoveryJournalFact{Version: 1, Organization: org, TargetType: "subject", Target: target}},
		{"retention_floor", recoveryJournalFact{Version: 1, Organization: org, TargetType: "business", FloorMicros: 1794200000000000}},
		{"retention_floor", recoveryJournalFact{Version: 1, Organization: org, TargetType: "identity", FloorMicros: 1794200000000000}},
		{"revoke_identity", recoveryJournalFact{Version: 1, Organization: org, TargetType: "device", Target: target}},
		{"revoke_identity", recoveryJournalFact{Version: 1, Organization: org, TargetType: "api_key", Target: target}},
		{"revoke_identity", recoveryJournalFact{Version: 1, Organization: org, TargetType: "account", Target: target}},
		{"admission_floor", recoveryJournalFact{Version: 1, Organization: org, TargetType: "telemetry", FloorMicros: 1794200000000000}},
		{"receipt_cutover", recoveryJournalFact{Version: 1, Organization: org, TargetType: "uuidv7", FloorMicros: 1794200000000000, Cutover: "019a0000-0000-7000-8000-000000000001"}},
	} {
		event := recoveryJournalTestEvent()
		event.Kind = spec.kind
		sealed, err := sealRecoveryJournalFact(master, event, spec.fact)
		if err != nil {
			t.Fatal(spec.kind, err)
		}
		actual, err := openRecoveryJournalFact(master, sealed)
		if err != nil || actual != spec.fact {
			t.Fatal("typed encrypted fact changed across its authenticated envelope", spec.kind, err)
		}
		invalid := spec.fact
		invalid.Organization = strings.ToUpper("abcdefab-1111-4111-8111-111111111111")
		if _, err := sealRecoveryJournalFact(master, event, invalid); err == nil {
			t.Fatal("noncanonical organization identifier was accepted")
		}
		invalid = spec.fact
		invalid.TargetType = "allow_access"
		if _, err := sealRecoveryJournalFact(master, event, invalid); err == nil {
			t.Fatal("permissive or cross-kind operation was accepted")
		}
		invalid = spec.fact
		if invalid.FloorMicros == 0 {
			invalid.FloorMicros = 1
		} else {
			invalid.Target = target
		}
		if _, err := sealRecoveryJournalFact(master, event, invalid); err == nil {
			t.Fatal("unrelated operation fields were accepted")
		}
	}
}

func TestRecoveryJournalFactAuthenticatedInvalidPayloadNeverReachesApplication(t *testing.T) {
	master := bytes.Repeat([]byte{23}, 32)
	valid := recoveryJournalFact{Version: 1, Organization: "11111111-1111-4111-8111-111111111111", TargetType: "subject", Target: "22222222-2222-4222-8222-222222222222"}
	wire, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	for _, plaintext := range [][]byte{
		[]byte(`"image-instead-of-fact"`), []byte(`{"v":1,"organization":[]}`), []byte(`null`),
		append(bytes.Clone(wire[:len(wire)-1]), []byte(`,"v":1}`)...),
		append(bytes.Clone(wire[:len(wire)-1]), []byte(`,"extra":true}`)...),
		append(bytes.Clone(wire), ' '),
	} {
		sealed, err := sealRecoveryJournalEvent(master, recoveryJournalTestEvent(), plaintext)
		if err != nil {
			t.Fatal(err)
		}
		if fact, err := openRecoveryJournalFact(master, sealed); err == nil || fact != (recoveryJournalFact{}) {
			t.Fatal("authenticated malformed plaintext escaped its typed decoder", err)
		}
	}
}
