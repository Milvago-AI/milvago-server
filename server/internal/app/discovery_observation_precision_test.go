package app

import (
	"encoding/json"
	"testing"
	"time"
)

func TestDiscoveryObservationPreservesInternalMicrosecondPrecision(t *testing.T) {
	var report discoveryReport
	if err := json.Unmarshal([]byte(discoveryObservationFixture), &report); err != nil {
		t.Fatal(err)
	}
	micros := report.ObservedAt*1000000 + 123456
	report.ObservedAtMicros = &micros
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	observation, err := encodeValidatedDiscoveryObservation(discoveryObservationOrg, discoveryObservationDevice, raw)
	if err != nil || !observation.occurredAt.Equal(time.UnixMicro(micros)) {
		t.Fatal("subsecond observation changed", observation.occurredAt, err)
	}
	micros += 1000000
	raw, err = json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = encodeValidatedDiscoveryObservation(discoveryObservationOrg, discoveryObservationDevice, raw); err == nil {
		t.Fatal("inconsistent clock fields accepted")
	}
}
