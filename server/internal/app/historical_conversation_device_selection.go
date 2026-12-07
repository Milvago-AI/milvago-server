package app

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"slices"
	"sort"
	"time"
)

const historicalConversationDeviceSelectionMax = 10000
const historicalConversationDeviceSelectionManifestSize = 3 + 256*34 + 32

// The encrypted request authenticates this small directory. A source batch loads
// only the encrypted buckets it needs, rather than an entire tenant fleet. Each
// bucket contains job-specific HMACs, never names or directly reusable UUIDs.
type historicalConversationDeviceSelectionWitness struct {
	Count  uint16
	Digest [32]byte
}

type historicalConversationDeviceSelectionManifest struct {
	Total   uint16
	Buckets [256]historicalConversationDeviceSelectionWitness
	Tag     [32]byte
}

func (m historicalConversationDeviceSelectionManifest) encode() []byte {
	wire := make([]byte, historicalConversationDeviceSelectionManifestSize)
	wire[0] = 1
	binary.BigEndian.PutUint16(wire[1:3], m.Total)
	for i, b := range m.Buckets {
		start := 3 + i*34
		binary.BigEndian.PutUint16(wire[start:start+2], b.Count)
		copy(wire[start+2:start+34], b.Digest[:])
	}
	copy(wire[len(wire)-32:], m.Tag[:])
	return wire
}

func decodeHistoricalConversationDeviceSelectionManifest(wire []byte) (historicalConversationDeviceSelectionManifest, error) {
	var m historicalConversationDeviceSelectionManifest
	if len(wire) != historicalConversationDeviceSelectionManifestSize || wire[0] != 1 {
		return m, errHistoricalArtifactEvidence
	}
	m.Total = binary.BigEndian.Uint16(wire[1:3])
	copy(m.Tag[:], wire[len(wire)-32:])
	if m.Total > historicalConversationDeviceSelectionMax || m.Tag == ([32]byte{}) {
		return historicalConversationDeviceSelectionManifest{}, errHistoricalArtifactEvidence
	}
	total := 0
	for i := range m.Buckets {
		start := 3 + i*34
		b := &m.Buckets[i]
		b.Count = binary.BigEndian.Uint16(wire[start : start+2])
		copy(b.Digest[:], wire[start+2:start+34])
		if (b.Count == 0) != (b.Digest == ([32]byte{})) || int(b.Count) > int(m.Total)-total {
			return historicalConversationDeviceSelectionManifest{}, errHistoricalArtifactEvidence
		}
		total += int(b.Count)
	}
	if total != int(m.Total) {
		return historicalConversationDeviceSelectionManifest{}, errHistoricalArtifactEvidence
	}
	return m, nil
}

type historicalConversationDeviceSelectionCodec struct {
	job                     historicalArtifactContext
	kind                    string
	indexKey, encryptionKey []byte
}

func newHistoricalConversationDeviceSelectionCodec(now time.Time, root []byte, job historicalArtifactContext, kind string) (*historicalConversationDeviceSelectionCodec, error) {
	if len(root) != 32 || job.Purpose != "request" || job.Index != 0 || job.limit(now) == 0 || (kind != "device_names" && kind != "query_names") {
		return nil, errHistoricalArtifactEvidence
	}
	wire, err := json.Marshal(job)
	if err != nil {
		return nil, err
	}
	derive := func(purpose string) ([]byte, error) {
		return hkdf.Key(sha256.New, root, nil, "milvago/history/conversation-device-selection/v1\x00"+kind+"\x00"+purpose+"\x00"+string(wire), 32)
	}
	index, err := derive("index")
	if err != nil {
		return nil, err
	}
	encryption, err := derive("encryption")
	if err != nil {
		clear(index)
		return nil, err
	}
	return &historicalConversationDeviceSelectionCodec{job, kind, index, encryption}, nil
}

func (c *historicalConversationDeviceSelectionCodec) clear() {
	if c != nil {
		clear(c.indexKey)
		clear(c.encryptionKey)
		c.indexKey = nil
		c.encryptionKey = nil
	}
}

func (c *historicalConversationDeviceSelectionCodec) valid(now time.Time) bool {
	return c != nil && len(c.indexKey) == 32 && len(c.encryptionKey) == 32 && c.job.limit(now) > 0
}

func (c *historicalConversationDeviceSelectionCodec) token(id string) [32]byte {
	var token [32]byte
	mac := hmac.New(sha256.New, c.indexKey)
	mac.Write([]byte("device/v1\x00"))
	mac.Write([]byte(id))
	mac.Sum(token[:0])
	return token
}

func (c *historicalConversationDeviceSelectionCodec) manifest(m historicalConversationDeviceSelectionManifest) []byte {
	wire := m.encode()
	mac := hmac.New(sha256.New, c.indexKey)
	mac.Write([]byte("directory/v1\x00"))
	mac.Write(wire[:len(wire)-32])
	mac.Sum(wire[len(wire)-32 : len(wire)-32])
	return wire
}

func (c *historicalConversationDeviceSelectionCodec) aad(manifest []byte, bucket uint8) ([]byte, error) {
	return json.Marshal(struct {
		Purpose  string                    `json:"purpose"`
		Job      historicalArtifactContext `json:"job"`
		Kind     string                    `json:"kind"`
		Manifest [32]byte                  `json:"manifest"`
		Bucket   uint8                     `json:"bucket"`
	}{"conversation-device-selection-bucket/v1", c.job, c.kind, sha256.Sum256(manifest), bucket})
}

// Admission supplies an already-authorized unique fleet. Deduplication makes
// equivalent name predicates produce the same directory, irrespective of order.
func (c *historicalConversationDeviceSelectionCodec) seal(now time.Time, ids []string) ([]byte, map[uint8][]byte, error) {
	if !c.valid(now) || len(ids) > historicalConversationDeviceSelectionMax {
		return nil, nil, errHistoricalArtifactEvidence
	}
	var buckets [256][][32]byte
	for _, id := range ids {
		if !historicalArtifactUUID(id) {
			return nil, nil, errHistoricalArtifactEvidence
		}
		token := c.token(id)
		buckets[token[0]] = append(buckets[token[0]], token)
	}
	var m historicalConversationDeviceSelectionManifest
	plain := map[uint8][]byte{}
	defer func() {
		for _, wire := range plain {
			clear(wire)
		}
		for i := range buckets {
			clear(buckets[i])
		}
	}()
	for i, tokens := range buckets {
		if len(tokens) == 0 {
			continue
		}
		slices.SortFunc(tokens, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
		tokens = slices.Compact(tokens)
		wire := make([]byte, 0, len(tokens)*32)
		for _, token := range tokens {
			wire = append(wire, token[:]...)
		}
		plain[uint8(i)] = wire
		m.Buckets[i] = historicalConversationDeviceSelectionWitness{uint16(len(tokens)), sha256.Sum256(wire)}
		m.Total += uint16(len(tokens))
	}
	manifest := c.manifest(m)
	sealed := make(map[uint8][]byte, len(plain))
	for bucket, wire := range plain {
		aad, err := c.aad(manifest, bucket)
		if err != nil {
			return nil, nil, err
		}
		aead, err := historicalArtifactAEAD(c.encryptionKey, aad)
		if err != nil {
			return nil, nil, err
		}
		sealed[bucket] = aead.Seal(nil, nil, wire, aad)
	}
	return manifest, sealed, nil
}

func (c *historicalConversationDeviceSelectionCodec) open(manifest []byte, m historicalConversationDeviceSelectionManifest, bucket uint8, ciphertext []byte) ([]byte, error) {
	want := m.Buckets[bucket]
	if want.Count == 0 || len(ciphertext) != int(want.Count)*32+28 {
		return nil, errHistoricalArtifactEvidence
	}
	aad, err := c.aad(manifest, bucket)
	if err != nil {
		return nil, err
	}
	aead, err := historicalArtifactAEAD(c.encryptionKey, aad)
	if err != nil {
		return nil, err
	}
	wire, err := aead.Open(nil, nil, ciphertext, aad)
	if err != nil {
		return nil, errHistoricalArtifactEvidence
	}
	fail := func() ([]byte, error) { clear(wire); return nil, errHistoricalArtifactEvidence }
	digest := sha256.Sum256(wire)
	if len(wire) != int(want.Count)*32 || !hmac.Equal(digest[:], want.Digest[:]) {
		return fail()
	}
	for i := 0; i < len(wire); i += 32 {
		if wire[i] != bucket || i > 0 && bytes.Compare(wire[i-32:i], wire[i:i+32]) >= 0 {
			return fail()
		}
	}
	return wire, nil
}

// The loader is called once for a bounded list of bucket addresses. Missing or
// altered evidence refuses the entire batch; it must never become a false match.
func (c *historicalConversationDeviceSelectionCodec) match(now time.Time, manifest []byte, ids []string, load func([]uint8) (map[uint8][]byte, error)) ([]bool, error) {
	if !c.valid(now) || len(ids) > 128 {
		return nil, errHistoricalArtifactEvidence
	}
	m, err := decodeHistoricalConversationDeviceSelectionManifest(manifest)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, c.indexKey)
	mac.Write([]byte("directory/v1\x00"))
	mac.Write(manifest[:len(manifest)-32])
	if !hmac.Equal(mac.Sum(nil), m.Tag[:]) {
		return nil, errHistoricalArtifactEvidence
	}
	tokens := make([][32]byte, len(ids))
	defer clear(tokens)
	needed := []uint8{}
	seen := [256]bool{}
	for i, id := range ids {
		if !historicalArtifactUUID(id) {
			return nil, errHistoricalArtifactEvidence
		}
		tokens[i] = c.token(id)
		bucket := tokens[i][0]
		if m.Buckets[bucket].Count > 0 && !seen[bucket] {
			needed = append(needed, bucket)
			seen[bucket] = true
		}
	}
	result := make([]bool, len(ids))
	if len(needed) == 0 {
		return result, nil
	}
	if load == nil {
		return nil, errHistoricalArtifactEvidence
	}
	slices.Sort(needed)
	loaded, err := load(slices.Clone(needed))
	if err != nil {
		return nil, err
	}
	if len(loaded) != len(needed) {
		return nil, errHistoricalArtifactEvidence
	}
	opened := map[uint8][]byte{}
	defer func() {
		for _, wire := range opened {
			clear(wire)
		}
	}()
	for _, bucket := range needed {
		wire, err := c.open(manifest, m, bucket, loaded[bucket])
		if err != nil {
			return nil, err
		}
		opened[bucket] = wire
	}
	for i, token := range tokens {
		wire := opened[token[0]]
		n := sort.Search(len(wire)/32, func(n int) bool { return bytes.Compare(wire[n*32:(n+1)*32], token[:]) >= 0 })
		result[i] = n < len(wire)/32 && hmac.Equal(wire[n*32:(n+1)*32], token[:])
	}
	return result, nil
}
