package app

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A snapshot is constructed and authenticated in full before publication.
// Never admit an organization or key version from an unverified envelope.
type wrappedContentKey struct {
	Org     string
	Version uint32
	Wrapped []byte
}

type contentVault struct {
	active map[string]uint32
	pins   map[string][48]byte
	keys   map[string]map[uint32]cipher.AEAD
}

const vaultPrefix = "mv3."

var errContentVault = errors.New("content key or ciphertext rejected")

func vaultBinding(org string, version uint32, usage, purpose string) []byte {
	// Length boundaries must remain unambiguous even for caller-supplied IDs.
	b, _ := json.Marshal([]string{"milvago/v3", org, strconv.FormatUint(uint64(version), 10), usage, purpose})
	return b
}

func vaultAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errContentVault
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func wrappingCipher(root []byte, org string, version uint32) (cipher.AEAD, error) {
	if len(root) != 32 || [32]byte(root) == [32]byte{} || org == "" || !utf8.ValidString(org) || version == 0 {
		return nil, errContentVault
	}
	key, err := hkdf.Key(sha512.New384, root, nil, string(vaultBinding(org, version, "wrap", "content")), 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return vaultAEAD(key)
}

func mintContentKey(root []byte, org string, version uint32) (wrappedContentKey, error) {
	wrap, err := wrappingCipher(root, org, version)
	if err != nil {
		return wrappedContentKey{}, err
	}
	dataKey := make([]byte, 32)
	defer clear(dataKey)
	if _, err := rand.Read(dataKey); err != nil {
		return wrappedContentKey{}, err
	}
	return wrappedContentKey{org, version, wrap.Seal(nil, nil, dataKey, vaultBinding(org, version, "wrap", "content"))}, nil
}

func loadContentVault(root []byte, records []wrappedContentKey) (*contentVault, error) {
	if len(records) == 0 {
		return nil, errContentVault
	}
	v := &contentVault{active: make(map[string]uint32), pins: make(map[string][48]byte), keys: make(map[string]map[uint32]cipher.AEAD)}
	for _, record := range records {
		org, version := record.Org, record.Version
		wrap, err := wrappingCipher(root, org, version)
		if err != nil || len(record.Wrapped) != 32+wrap.Overhead() || v.keys[org][version] != nil {
			return nil, errContentVault
		}
		key, err := wrap.Open(nil, nil, record.Wrapped, vaultBinding(org, version, "wrap", "content"))
		if err != nil {
			return nil, errContentVault
		}
		data, err := vaultAEAD(key)
		clear(key)
		if err != nil {
			return nil, err
		}
		if v.keys[org] == nil {
			v.keys[org] = make(map[uint32]cipher.AEAD)
		}
		v.keys[org][version] = data
		if version > v.active[org] {
			v.active[org] = version
			v.pins[org] = sha512.Sum384(record.Wrapped)
		}
	}
	return v, nil
}

func (v *contentVault) seal(org, purpose string, plain []byte) (string, error) {
	version := v.active[org]
	c := v.keys[org][version]
	if c == nil || purpose == "" || !utf8.ValidString(purpose) {
		return "", errContentVault
	}
	raw := c.Seal(nil, nil, plain, vaultBinding(org, version, "content", purpose))
	return vaultPrefix + strconv.FormatUint(uint64(version), 10) + "." + base64.StdEncoding.EncodeToString(raw), nil
}

func vaultVersion(label string) (uint32, bool) {
	n, err := strconv.ParseUint(label, 10, 32)
	return uint32(n), err == nil && n > 0 && strconv.FormatUint(n, 10) == label
}
func (v *contentVault) open(org, purpose, text string) ([]byte, error) {
	rest, ok := strings.CutPrefix(text, vaultPrefix)
	if !ok || v == nil || purpose == "" || !utf8.ValidString(purpose) {
		return nil, errContentVault
	}
	label, payload, ok := strings.Cut(rest, ".")
	version, valid := vaultVersion(label)
	if !ok || !valid {
		return nil, errContentVault
	}
	c := v.keys[org][version]
	if c == nil || strings.ContainsAny(payload, "\r\n") {
		return nil, errContentVault
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(payload)
	if err != nil || len(raw) < c.Overhead() {
		return nil, errContentVault
	}
	return c.Open(nil, nil, raw, vaultBinding(org, version, "content", purpose))
}
