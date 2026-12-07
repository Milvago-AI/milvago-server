package app

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

const discoveryObservationFixture = `{"version":1,"catalog_revision":1,"settings_revision":1,"run_id":null,"scope":"endpoint","sequence":42,"page":0,"pages":1,"observed_at":1730000000,"complete":true,"entities":[{"id":"host/one","kind":"host","display":{"hostname":"private-host"}}],"relations":[],"coverage":[],"result":{"identifications":[],"communications":[],"queries":[],"evaluated_facts":0,"unknown_conditions":0}}`
const discoveryObservationOrg = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
const discoveryObservationDevice = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

func TestDiscoveryObservationRetainsExactPageWithoutPublishingDisplay(t *testing.T) {
	raw := []byte(discoveryObservationFixture)
	value, err := encodeValidatedDiscoveryObservation(discoveryObservationOrg, discoveryObservationDevice, raw)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(value.privateCompressed))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	decoded, err := io.ReadAll(io.LimitReader(reader, discoveryObservationWireLimit+1))
	if err != nil || !bytes.Equal(raw, decoded) || value.fingerprint != sha256.Sum256(raw) {
		t.Fatal("the exact accepted page was not retained", err)
	}
	if bytes.Contains(value.metadata, []byte("private-host")) || bytes.Contains(value.metadata, []byte(`"display"`)) {
		t.Fatal("private display escaped into worker metadata")
	}
	var metadata discoveryReport
	if err = json.Unmarshal(value.metadata, &metadata); err != nil || len(metadata.Entities) != 1 || metadata.Entities[0].ID != "host/one" ||
		metadata.Sequence != 42 || metadata.ObservedAt != 1730000000 || value.occurredAt.Unix() != 1730000000 || value.pages != 1 {
		t.Fatal("observation metadata was lost", err)
	}
	if !readmodelUUIDPattern.MatchString(value.id) || value.id[14] != '8' {
		t.Fatal("observation identity is not a versioned UUID")
	}
}

func TestDiscoveryObservationRetryIdentityCannotHideChangedPayload(t *testing.T) {
	encode := func(org, device, raw string) discoveryObservation {
		t.Helper()
		value, err := encodeValidatedDiscoveryObservation(org, device, []byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	first := encode(discoveryObservationOrg, discoveryObservationDevice, discoveryObservationFixture)
	retry := encode(strings.ToUpper(discoveryObservationOrg), strings.ToUpper(discoveryObservationDevice), discoveryObservationFixture)
	if retry.id != first.id || retry.fingerprint != first.fingerprint {
		t.Fatal("the same page acquired a new observation identity")
	}
	for _, body := range []string{
		strings.ReplaceAll(discoveryObservationFixture, "private-host", "changed-host"),
		strings.ReplaceAll(discoveryObservationFixture, "1730000000", "1730000001"),
		discoveryObservationFixture + "\n",
	} {
		changed := encode(discoveryObservationOrg, discoveryObservationDevice, body)
		if changed.id != first.id || changed.fingerprint == first.fingerprint {
			t.Fatal("a rewritten page escaped immutable receipt comparison")
		}
	}
	for _, body := range []string{
		strings.ReplaceAll(discoveryObservationFixture, `"sequence":42`, `"sequence":43`),
		strings.ReplaceAll(discoveryObservationFixture, `"scope":"endpoint"`, `"scope":"host/one"`),
		strings.ReplaceAll(discoveryObservationFixture, `"page":0,"pages":1`, `"page":1,"pages":2`),
	} {
		if encode(discoveryObservationOrg, discoveryObservationDevice, body).id == first.id {
			t.Fatal("distinct page identities collided")
		}
	}
	if encode(discoveryObservationDevice, discoveryObservationOrg, discoveryObservationFixture).id == first.id {
		t.Fatal("observation crossed a tenant or device boundary")
	}
}

func TestDiscoveryObservationRejectsUnboundedOrMalformedFrames(t *testing.T) {
	for _, raw := range []string{"", `"data:image/png"`, discoveryObservationFixture + `{}`, strings.Repeat(" ", discoveryObservationWireLimit+1),
		strings.ReplaceAll(discoveryObservationFixture, `"version":1`, `"version":2`),
		strings.ReplaceAll(discoveryObservationFixture, `"sequence":42`, `"sequence":0`),
		strings.ReplaceAll(discoveryObservationFixture, `"pages":1`, `"pages":0`),
		strings.ReplaceAll(discoveryObservationFixture, `"page":0`, `"page":1`),
		strings.ReplaceAll(discoveryObservationFixture, `"pages":1`, `"pages":257`)} {
		if _, err := encodeValidatedDiscoveryObservation(discoveryObservationOrg, discoveryObservationDevice, []byte(raw)); !errors.Is(err, errDiscoveryObservation) {
			t.Fatal("invalid observation frame accepted", err)
		}
	}
	if _, err := encodeValidatedDiscoveryObservation("image/png", discoveryObservationDevice, []byte(discoveryObservationFixture)); !errors.Is(err, errDiscoveryObservation) {
		t.Fatal("invalid observation tenant accepted", err)
	}
	invalid := bytes.ReplaceAll([]byte(discoveryObservationFixture), []byte("private-host"), []byte{0xff})
	if _, err := encodeValidatedDiscoveryObservation(discoveryObservationOrg, discoveryObservationDevice, invalid); !errors.Is(err, errDiscoveryObservation) {
		t.Fatal("invalid UTF-8 observation accepted", err)
	}
}

func TestDiscoveryObservationSealingBindsTenantDeviceIdentityAndDeadline(t *testing.T) {
	a := &App{config: Config{ContentKeys: map[int][]byte{1: bytes.Repeat([]byte{1}, 32)}, ContentVersion: 1}}
	at := time.Unix(1730000000, 0).UTC()
	until := at.Add(24*time.Hour + 123456789*time.Nanosecond)
	value, err := a.sealDiscoveryObservation(discoveryObservationOrg, discoveryObservationDevice, []byte(discoveryObservationFixture), until)
	if err != nil {
		t.Fatal(err)
	}
	if value.privateCompressed != nil || !value.privateUntil.Equal(until.Truncate(time.Microsecond)) || strings.Contains(value.privateCiphertext, "private-host") {
		t.Fatal("unsealed body or unrepresentable deadline escaped sealing")
	}
	now := at.Add(time.Hour)
	read := func(org, device, id string, deadline time.Time, digest [32]byte, ciphertext string) ([]byte, error) {
		return a.openDiscoveryObservation(now, org, device, id, deadline, digest, ciphertext)
	}
	plain, err := read(discoveryObservationOrg, discoveryObservationDevice, value.id, value.privateUntil, value.fingerprint, value.privateCiphertext)
	if err != nil || string(plain) != discoveryObservationFixture {
		t.Fatal("sealed observation did not round trip", err)
	}
	wrongDigest := value.fingerprint
	wrongDigest[0] ^= 1
	for _, call := range []func() ([]byte, error){
		func() ([]byte, error) {
			return read(discoveryObservationDevice, discoveryObservationOrg, value.id, value.privateUntil, value.fingerprint, value.privateCiphertext)
		},
		func() ([]byte, error) {
			return read(discoveryObservationOrg, discoveryObservationOrg, value.id, value.privateUntil, value.fingerprint, value.privateCiphertext)
		},
		func() ([]byte, error) {
			return read(discoveryObservationOrg, discoveryObservationDevice, discoveryObservationOrg, value.privateUntil, value.fingerprint, value.privateCiphertext)
		},
		func() ([]byte, error) {
			return read(discoveryObservationOrg, discoveryObservationDevice, value.id, value.privateUntil.Add(time.Microsecond), value.fingerprint, value.privateCiphertext)
		},
		func() ([]byte, error) {
			return read(discoveryObservationOrg, discoveryObservationDevice, value.id, value.privateUntil, wrongDigest, value.privateCiphertext)
		},
		func() ([]byte, error) {
			return read(discoveryObservationOrg, discoveryObservationDevice, value.id, value.privateUntil, value.fingerprint, value.privateCiphertext[:len(value.privateCiphertext)-1])
		},
	} {
		if _, err := call(); !errors.Is(err, errDiscoveryObservation) {
			t.Fatal("altered observation envelope was accepted", err)
		}
	}
	if _, err := a.openDiscoveryObservation(value.privateUntil, discoveryObservationOrg, discoveryObservationDevice, value.id, value.privateUntil, value.fingerprint, value.privateCiphertext); !errors.Is(err, errDiscoveryObservation) {
		t.Fatal("expired observation was opened", err)
	}
	rotated := &App{config: Config{ContentKeys: map[int][]byte{1: bytes.Repeat([]byte{1}, 32), 2: bytes.Repeat([]byte{2}, 32)}, ContentVersion: 2}}
	if _, err := rotated.openDiscoveryObservation(now, discoveryObservationOrg, discoveryObservationDevice, value.id, value.privateUntil, value.fingerprint, value.privateCiphertext); err != nil {
		t.Fatal("retained content key could not open an older observation", err)
	}
	retired := &App{config: Config{ContentKeys: map[int][]byte{2: bytes.Repeat([]byte{2}, 32)}, ContentVersion: 2}}
	if _, err := retired.openDiscoveryObservation(now, discoveryObservationOrg, discoveryObservationDevice, value.id, value.privateUntil, value.fingerprint, value.privateCiphertext); !errors.Is(err, errDiscoveryObservation) {
		t.Fatal("observation fell back to an unrelated content key", err)
	}
}

func TestDiscoveryObservationOpeningBoundsAuthenticatedCompressedData(t *testing.T) {
	a := &App{config: Config{ContentKeys: map[int][]byte{1: bytes.Repeat([]byte{1}, 32)}, ContentVersion: 1}}
	at := time.Unix(1730000000, 0).UTC()
	value, err := encodeValidatedDiscoveryObservation(discoveryObservationOrg, discoveryObservationDevice, []byte(discoveryObservationFixture))
	if err != nil {
		t.Fatal(err)
	}
	var oversized bytes.Buffer
	writer := gzip.NewWriter(&oversized)
	if _, err = writer.Write(bytes.Repeat([]byte{'x'}, discoveryObservationWireLimit+1)); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	until := at.Add(24 * time.Hour)
	for _, compressed := range [][]byte{oversized.Bytes(), append(bytes.Clone(value.privateCompressed), value.privateCompressed...), []byte("not-gzip")} {
		sealed, err := a.sealShadow(discoveryObservationOrg, discoveryObservationPurpose(value.id, until), compressed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.openDiscoveryObservation(at.Add(time.Hour), discoveryObservationOrg, discoveryObservationDevice, value.id, until, value.fingerprint, sealed); !errors.Is(err, errDiscoveryObservation) {
			t.Fatal("malformed or oversized authenticated compressed data accepted", err)
		}
	}
}
