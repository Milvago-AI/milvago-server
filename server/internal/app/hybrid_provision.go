package app

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

const provisionLimit = 16 << 20

var errProvisionChannel = errors.New("hybrid bootstrap failed: check private channel.json, organization inventory and provisioning lock")

// Only device issuers and policy seeds belong to the deployment job.
// The server certificate is supplied separately and the release keys stay offline.
func initialTenantMaterial(id string) (tenantMaterial, error) {
	var zero tenantMaterial
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return zero, err
	}
	now := time.Now().UTC()
	var serial [16]byte
	rand.Read(serial[:])
	serial[0] |= 1
	cert := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(serial[:]),
		Subject:      pkix.Name{CommonName: "Milvago device issuer " + id},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0),
		BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		return zero, err
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return zero, err
	}
	seed := make([]byte, 32)
	rand.Read(seed)
	return tenantMaterial{ID: id, Keyset: "initial-" + rand.Text(), Seed: seed, Certificate: der, Key: priv}, nil
}

// Refuse ambiguous fields or lossy conversions before rewriting private data.
func readProvisionProfile(root *os.Root) (channelSettings, os.FileInfo, error) {
	var spec channelSettings
	info, err := root.Lstat("channel.json")
	if err != nil || !info.Mode().IsRegular() || !privateProvisionEntry(info) || info.Mode().Perm() != 0600 || info.Size() > provisionLimit {
		return spec, nil, errProvisionChannel
	}
	file, err := root.Open("channel.json")
	if err != nil {
		return spec, nil, errProvisionChannel
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !os.SameFile(info, st) || st.Mode() != info.Mode() || !privateProvisionEntry(st) {
		return spec, nil, errProvisionChannel
	}
	raw, err := io.ReadAll(io.LimitReader(file, provisionLimit+1))
	defer clear(raw)
	if err != nil || int64(len(raw)) != info.Size() {
		return spec, nil, errProvisionChannel
	}
	obj, err := decodeDLPJSONLimits(raw, 8, 65536)
	if err != nil || json.Unmarshal(raw, &spec) != nil || spec.Tenants == nil {
		return spec, nil, errProvisionChannel
	}
	canonical, err := json.Marshal(spec)
	defer clear(canonical)
	if err != nil {
		return spec, nil, errProvisionChannel
	}
	decoded, err := decodeDLPJSONLimits(canonical, 8, 65536)
	if err != nil || !reflect.DeepEqual(obj, decoded) {
		return spec, nil, errProvisionChannel
	}
	return spec, info, nil
}

func provisionHybridChannel(config Config, orgs []string) error {
	dir := os.Getenv("MILVAGO_HYBRID_PROVISION_DIR")
	if dir == "" {
		return nil
	}
	if config.ProcessRole() != RoleMigrate || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || len(orgs) == 0 {
		return errProvisionChannel
	}
	parent, err := os.Lstat(dir)
	if err != nil || !parent.IsDir() || !privateProvisionEntry(parent) || parent.Mode().Perm() != 0700 {
		return errProvisionChannel
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errProvisionChannel
	}
	defer root.Close()
	st, err := root.Stat(".")
	if err != nil || !os.SameFile(parent, st) || !privateProvisionEntry(st) || st.Mode() != parent.Mode() || root.Mkdir(".provision.lock", 0700) != nil {
		return errProvisionChannel
	}
	defer root.Remove(".provision.lock")
	spec, original, err := readProvisionProfile(root)
	if err != nil {
		return errProvisionChannel
	}
	wanted := make(map[string]bool, len(orgs))
	for _, id := range orgs {
		if !uuidPattern.MatchString(id) || strings.ToLower(id) != id || wanted[id] {
			return errProvisionChannel
		}
		wanted[id] = true
	}
	// A different database or a retired organization requires explicit review.
	for _, t := range spec.Tenants {
		if !wanted[t.ID] {
			return errProvisionChannel
		}
		delete(wanted, t.ID)
	}
	for _, id := range orgs {
		if wanted[id] {
			t, err := initialTenantMaterial(id)
			if err != nil {
				return errProvisionChannel
			}
			spec.Tenants = append(spec.Tenants, t)
		}
	}
	if configureChannel(&config, spec, nil) != nil || config.checkPublisherSeparation() != nil {
		return errProvisionChannel
	}
	if len(wanted) == 0 {
		return nil
	}
	data, err := json.Marshal(spec)
	defer clear(data)
	if err != nil || len(data) > provisionLimit {
		return errProvisionChannel
	}
	const tmp = ".provision.lock/channel.next"
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errProvisionChannel
	}
	defer root.Remove(tmp)
	_, err = io.Copy(f, bytes.NewReader(data))
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return errProvisionChannel
	}
	current, err := root.Lstat("channel.json")
	if err != nil || !os.SameFile(original, current) || !privateProvisionEntry(current) || current.Mode() != original.Mode() ||
		current.Size() != original.Size() || !current.ModTime().Equal(original.ModTime()) {
		return errProvisionChannel
	}
	directory, err := root.Open(".")
	if err != nil {
		return errProvisionChannel
	}
	defer directory.Close()
	if root.Rename(tmp, "channel.json") != nil || directory.Sync() != nil {
		return errProvisionChannel
	}
	return nil
}
