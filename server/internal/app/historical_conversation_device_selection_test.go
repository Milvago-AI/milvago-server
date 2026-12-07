package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"time"
)

func historicalConversationDeviceSelectionFixture(t *testing.T) (time.Time, []byte, historicalArtifactContext, *historicalConversationDeviceSelectionCodec) {
	t.Helper()
	now, root, scope := historicalArtifactFixture()
	scope.Purpose, scope.Index = "request", 0
	c, err := newHistoricalConversationDeviceSelectionCodec(now, root, scope, "device_names")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.clear)
	return now, root, scope, c
}

func TestHistoricalConversationDeviceSelectionFullFleetUsesOnlyRequestedBuckets(t *testing.T) {
	now, _, _, c := historicalConversationDeviceSelectionFixture(t)
	ids := make([]string, 8000)
	for i := range ids {
		ids[i] = historicalTestID(90000 + i)
	}
	manifest, shards, err := c.seal(now, ids)
	if err != nil {
		t.Fatal(err)
	}
	m, err := decodeHistoricalConversationDeviceSelectionManifest(manifest)
	if err != nil || m.Total != 8000 || !bytes.Equal(manifest, m.encode()) || len(shards) > 256 {
		t.Fatal("invalid full fleet directory", err)
	}
	allBytes := 0
	for _, wire := range shards {
		allBytes += len(wire)
	}
	if allBytes != 8000*32+28*len(shards) || len(manifest) != 8739 {
		t.Fatal("fleet storage is not bounded", allBytes, len(manifest))
	}
	loadCalls, loadedBytes, maxBuckets := 0, 0, 0
	load := func(needed []uint8) (map[uint8][]byte, error) {
		loadCalls++
		if len(needed) > 128 || !slices.IsSorted(needed) || len(slices.Compact(slices.Clone(needed))) != len(needed) {
			t.Fatal("unbounded or duplicate bucket request")
		}
		maxBuckets = max(maxBuckets, len(needed))
		result := map[uint8][]byte{}
		for _, bucket := range needed {
			result[bucket] = shards[bucket]
			loadedBytes += len(shards[bucket])
		}
		return result, nil
	}
	for start := 0; start < len(ids); start += 128 {
		batch := ids[start:min(start+128, len(ids))]
		matched, err := c.match(now, manifest, batch, load)
		if err != nil || len(matched) != len(batch) {
			t.Fatal("full fleet batch failed", err)
		}
		for _, yes := range matched {
			if !yes {
				t.Fatal("selected device disappeared")
			}
		}
	}
	before := loadedBytes
	matched, err := c.match(now, manifest, []string{ids[0], historicalTestID(999999)}, load)
	if err != nil || !slices.Equal(matched, []bool{true, false}) || loadedBytes-before >= allBytes {
		t.Fatal("point membership read the entire fleet", err)
	}
	if loadCalls != 64 {
		t.Fatal("loader called more than once per batch", loadCalls)
	}
	t.Logf("device_selection fleet=8000 manifest_bytes=%d encrypted_bytes=%d max_requested_buckets=%d point_bytes=%d no_identity_keys=true not_capacity_evidence=true", len(manifest), allBytes, maxBuckets, loadedBytes-before)
}

func TestHistoricalConversationDeviceSelectionCanonicalAndBoundaries(t *testing.T) {
	now, _, _, c := historicalConversationDeviceSelectionFixture(t)
	ids := make([]string, 10000)
	for i := range ids {
		ids[i] = historicalTestID(100000 + i)
	}
	manifest, shards, err := c.seal(now, ids)
	if err != nil {
		t.Fatal("exact fleet ceiling rejected", err)
	}
	slices.Reverse(ids)
	again, encrypted, err := c.seal(now, ids)
	if err != nil || !bytes.Equal(manifest, again) {
		t.Fatal("selection depends on input order", err)
	}
	for bucket, wire := range shards {
		if bytes.Equal(wire, encrypted[bucket]) {
			t.Fatal("encryption reused nonce")
		}
	}
	one, _, err := c.seal(now, []string{ids[0], ids[0]})
	if err != nil {
		t.Fatal(err)
	}
	single, _, err := c.seal(now, ids[:1])
	if err != nil || !bytes.Equal(one, single) {
		t.Fatal("duplicate device changed selection")
	}
	if _, _, err = c.seal(now, append(ids, ids[0])); err == nil {
		t.Fatal("oversized fleet accepted")
	}
	for _, id := range []string{"data:image/png", "", "A0000000-0000-0000-0000-000000000001", historicalTestID(1) + "\x00"} {
		if _, _, err = c.seal(now, []string{id}); err == nil {
			t.Fatal("malformed device accepted")
		}
	}
	empty, noShards, err := c.seal(now, nil)
	if err != nil || len(noShards) != 0 {
		t.Fatal("empty selection failed")
	}
	matched, err := c.match(now, empty, ids[:128], nil)
	if err != nil || slices.Contains(matched, true) {
		t.Fatal("empty selection became unrestricted")
	}
	if _, err = c.match(now, manifest, ids[:129], nil); err == nil {
		t.Fatal("oversized probe batch accepted")
	}
}

func TestHistoricalConversationDeviceSelectionRejectsMissingCorruptAndForeignEvidence(t *testing.T) {
	now, root, scope, c := historicalConversationDeviceSelectionFixture(t)
	id := historicalTestID(121001)
	manifest, shards, err := c.seal(now, []string{id})
	if err != nil {
		t.Fatal(err)
	}
	bucket := c.token(id)[0]
	good := shards[bucket]
	load := func(wire []byte) func([]uint8) (map[uint8][]byte, error) {
		return func([]uint8) (map[uint8][]byte, error) { return map[uint8][]byte{bucket: wire}, nil }
	}
	bad := slices.Clone(good)
	bad[len(bad)-1] ^= 1
	for _, wire := range [][]byte{nil, {}, good[:len(good)-1], append(slices.Clone(good), 0), bad} {
		if result, err := c.match(now, manifest, []string{id}, load(wire)); err == nil || result != nil {
			t.Fatal("missing or corrupt bucket returned a partial result")
		}
	}
	for _, loader := range []func([]uint8) (map[uint8][]byte, error){nil, func([]uint8) (map[uint8][]byte, error) { return nil, nil }, func([]uint8) (map[uint8][]byte, error) { return map[uint8][]byte{bucket: good, bucket + 1: good}, nil }} {
		if result, err := c.match(now, manifest, []string{id}, loader); err == nil || result != nil {
			t.Fatal("incompatible loader evidence accepted")
		}
	}
	sentinel := errors.New("synthetic unavailable storage")
	if result, err := c.match(now, manifest, []string{id}, func([]uint8) (map[uint8][]byte, error) { return nil, sentinel }); !errors.Is(err, sentinel) || result != nil {
		t.Fatal("storage error became nonmembership")
	}
	for _, mutate := range []func(*historicalArtifactContext){func(s *historicalArtifactContext) { s.Job = historicalTestID(121002) }, func(s *historicalArtifactContext) { s.Organization = historicalTestID(121003) }, func(s *historicalArtifactContext) { s.Actor = historicalTestID(121004) }, func(s *historicalArtifactContext) {
		s.Authority = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	}, func(s *historicalArtifactContext) { s.KeyID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }, func(s *historicalArtifactContext) { s.ExpiresMicros -= 1000 }} {
		other := scope
		mutate(&other)
		x, err := newHistoricalConversationDeviceSelectionCodec(now, root, other, "device_names")
		if err != nil {
			t.Fatal(err)
		}
		if result, err := x.match(now, manifest, []string{id}, load(good)); err == nil || result != nil {
			t.Fatal("selection crossed immutable job context")
		}
		x.clear()
	}
	other, err := newHistoricalConversationDeviceSelectionCodec(now, root, scope, "query_names")
	if err != nil {
		t.Fatal(err)
	}
	defer other.clear()
	if _, err = other.match(now, manifest, []string{id}, load(good)); err == nil {
		t.Fatal("selection crossed filter purposes")
	}
	if _, err = c.match(now.Add(24*time.Hour), manifest, []string{id}, load(good)); err == nil {
		t.Fatal("expired selection accepted")
	}
	c.clear()
	if _, err = c.match(now, manifest, []string{id}, load(good)); err == nil {
		t.Fatal("cleared codec remained usable")
	}
}

func TestHistoricalConversationDeviceSelectionMalformedDirectoryAndAuthenticatedPayload(t *testing.T) {
	now, _, _, c := historicalConversationDeviceSelectionFixture(t)
	id := historicalTestID(122001)
	manifest, shards, err := c.seal(now, []string{id})
	if err != nil {
		t.Fatal(err)
	}
	bucket := c.token(id)[0]
	badVersion := slices.Clone(manifest)
	badVersion[0] = 2
	badTotal := slices.Clone(manifest)
	binary.BigEndian.PutUint16(badTotal[1:3], 10001)
	badCount := slices.Clone(manifest)
	binary.BigEndian.PutUint16(badCount[3+int(bucket)*34:], 2)
	badEmpty := slices.Clone(manifest)
	badEmpty[3+int(bucket+1)*34+2] = 1
	for _, wire := range [][]byte{nil, manifest[:len(manifest)-1], append(slices.Clone(manifest), 0), badVersion, badTotal, badCount, badEmpty} {
		if _, err := decodeHistoricalConversationDeviceSelectionManifest(wire); err == nil {
			t.Fatal("noncanonical directory accepted")
		}
	}
	m, err := decodeHistoricalConversationDeviceSelectionManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	// Possession of the worker root cannot make a malformed payload canonical.
	token := c.token(id)
	for _, plain := range [][]byte{append(slices.Clone(token[:]), token[:]...), append([]byte{bucket + 1}, token[1:]...)} {
		forged := m
		forged.Total = uint16(len(plain) / 32)
		forged.Buckets[bucket] = historicalConversationDeviceSelectionWitness{forged.Total, sha256.Sum256(plain)}
		wire := c.manifest(forged)
		aad, err := c.aad(wire, bucket)
		if err != nil {
			t.Fatal(err)
		}
		aead, err := historicalArtifactAEAD(c.encryptionKey, aad)
		if err != nil {
			t.Fatal(err)
		}
		cipher := aead.Seal(nil, nil, plain, aad)
		if result, err := c.match(now, wire, []string{id}, func([]uint8) (map[uint8][]byte, error) { return map[uint8][]byte{bucket: cipher}, nil }); err == nil || result != nil {
			t.Fatal("authenticated malformed tokens accepted")
		}
	}
	badManifest := slices.Clone(manifest)
	badManifest[3+int(bucket)*34+2] ^= 1
	if result, err := c.match(now, badManifest, []string{id}, func([]uint8) (map[uint8][]byte, error) { return shards, nil }); err == nil || result != nil {
		t.Fatal("directory substitution accepted")
	}
}
