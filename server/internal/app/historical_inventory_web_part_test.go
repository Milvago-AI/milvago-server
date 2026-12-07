package app

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

func historicalInventoryWebPartFixture() (time.Time, []byte, historicalArtifactContext, historicalQuery, historicalInventoryWebDelta) {
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	device := historicalTestID(1511)
	scope := historicalArtifactContext{Version: 1, Organization: historicalTestID(1512), Actor: historicalTestID(1513), Job: historicalTestID(1514),
		KeyID: strings.Repeat("2", 32), Authority: strings.Repeat("a", 64), Purpose: "request", ExpiresMicros: now.Add(time.Hour).UnixMicro()}
	q := historicalQuery{Version: 1, Family: "inventory", From: now.Add(-2 * time.Hour), Until: now.Add(-time.Minute)}
	delta := historicalInventoryWebDelta{Provider: "synthetic.invalid", Device: device, Visits: 7, Blocked: 3,
		FirstAt: q.From.Add(time.Minute), LastAt: q.From.Add(2 * time.Minute)}
	return now, bytes.Repeat([]byte{71}, 32), scope, q, delta
}

func TestHistoricalInventoryWebPartAuthenticatesJobGroupDeviceAndCheckpoint(t *testing.T) {
	now, master, scope, q, delta := historicalInventoryWebPartFixture()
	tokens, cipher, err := sealHistoricalInventoryWebPart(now, master, scope, q, 3, delta)
	if err != nil {
		t.Fatal(err)
	}
	again, repeated, err := sealHistoricalInventoryWebPart(now, master, scope, q, 3, delta)
	if err != nil || again != tokens || bytes.Equal(cipher, repeated) {
		t.Fatal("stable opaque addresses reused encrypted nonce", err)
	}
	if got, err := openHistoricalInventoryWebPart(now, master, scope, q, tokens, 3, cipher); err != nil || got != delta {
		t.Fatal("could not open exact counters", got, err)
	}
	otherDevice, err := historicalInventoryWebTokens(now, master, scope, delta.Provider, historicalTestID(1515))
	if err != nil || otherDevice.Group != tokens.Group || otherDevice.Device == tokens.Device {
		t.Fatal("device/group address conflated", err)
	}
	otherProvider, err := historicalInventoryWebTokens(now, master, scope, "other.invalid", delta.Device)
	if err != nil || otherProvider.Group == tokens.Group || otherProvider.Device != tokens.Device {
		t.Fatal("provider/device address conflated", err)
	}
	otherJob := scope
	otherJob.Job = historicalTestID(1516)
	other, err := historicalInventoryWebTokens(now, master, otherJob, delta.Provider, delta.Device)
	if err != nil || other.Group == tokens.Group || other.Device == tokens.Device {
		t.Fatal("opaque addresses linked independent jobs", err)
	}
	corrupt := bytes.Clone(cipher)
	corrupt[len(corrupt)-1] ^= 1
	for _, tc := range []struct {
		name     string
		now      time.Time
		scope    historicalArtifactContext
		key      []byte
		tokens   historicalInventoryPartTokens
		sequence uint32
		cipher   []byte
	}{
		{"different job", now, otherJob, master, tokens, 3, cipher},
		{"different group", now, scope, master, otherProvider, 3, cipher},
		{"different device", now, scope, master, otherDevice, 3, cipher},
		{"different checkpoint", now, scope, master, tokens, 4, cipher},
		{"different root", now, scope, bytes.Repeat([]byte{72}, 32), tokens, 3, cipher},
		{"changed cipher", now, scope, master, tokens, 3, corrupt},
		{"expired", now.Add(time.Hour), scope, master, tokens, 3, cipher},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := openHistoricalInventoryWebPart(tc.now, tc.key, tc.scope, q, tc.tokens, tc.sequence, tc.cipher); err != errHistoricalArtifactEvidence {
				t.Fatal("invalid custody opened aggregate", err)
			}
		})
	}
	narrow := q
	narrow.Filters.Providers = []string{"other.invalid"}
	if _, err := openHistoricalInventoryWebPart(now, master, scope, narrow, tokens, 3, cipher); err != errHistoricalArtifactEvidence {
		t.Fatal("narrowed scope opened an excluded group", err)
	}
}

func TestHistoricalInventoryWebPartRejectsMalformedAuthenticatedCounters(t *testing.T) {
	now, master, scope, q, delta := historicalInventoryWebPartFixture()
	tokens, _, err := sealHistoricalInventoryWebPart(now, master, scope, q, 2, delta)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := historicalInventoryWebPartAAD(scope, tokens, 2)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := historicalArtifactAEAD(master, aad)
	if err != nil {
		t.Fatal(err)
	}
	correct, err := json.Marshal(delta)
	if err != nil {
		t.Fatal(err)
	}
	for _, wire := range [][]byte{
		bytes.Replace(correct, []byte(`"visits":7`), []byte(`"visits":"data:image/png;base64,AAAA"`), 1),
		bytes.Replace(correct, []byte(`"blocked":3,`), nil, 1),
		bytes.Replace(correct, []byte(`"blocked":3`), []byte(`"blocked":3,"blocked":1`), 1),
		bytes.Replace(correct, []byte(`"blocked":3`), []byte(`"blocked":8`), 1),
		bytes.Replace(correct, []byte(`"provider":"synthetic.invalid"`), []byte(`"provider":"other.invalid"`), 1),
		bytes.Replace(correct, []byte(`"blocked":3`), []byte(`"blocked":3,"account":"private-history-test"`), 1),
		bytes.Repeat([]byte{' '}, historicalInventoryWebPartLimit+1),
	} {
		if bytes.Equal(wire, correct) {
			t.Fatal("malformed fixture did not change the message")
		}
		cipher := aead.Seal(nil, nil, wire, aad)
		if _, err := openHistoricalInventoryWebPart(now, master, scope, q, tokens, 2, cipher); err != errHistoricalArtifactEvidence {
			t.Fatal("authenticated but invalid part was accepted", err)
		}
	}
}

func TestHistoricalInventoryWebPartMergeIsExactAndRejectsOverflow(t *testing.T) {
	_, _, _, q, a := historicalInventoryWebPartFixture()
	b := a
	b.Visits, b.Blocked, b.FirstAt, b.LastAt = 12, 5, a.FirstAt.Add(-time.Second), a.LastAt.Add(time.Second)
	sum, err := mergeHistoricalInventoryWebParts(q, a, b)
	if err != nil || sum.Visits != 19 || sum.Blocked != 8 || sum.FirstAt != b.FirstAt || sum.LastAt != b.LastAt {
		t.Fatal("aggregate merge changed exact counts or range", sum, err)
	}
	overflow := a
	overflow.Visits = math.MaxInt64
	if _, err := mergeHistoricalInventoryWebParts(q, overflow, b); err != errHistoricalArtifactEvidence {
		t.Fatal("counter overflow accepted", err)
	}
	b.Device = historicalTestID(1519)
	if _, err := mergeHistoricalInventoryWebParts(q, a, b); err != errHistoricalArtifactEvidence {
		t.Fatal("merged distinct devices", err)
	}
}
