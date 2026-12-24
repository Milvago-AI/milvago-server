package app

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const provisionOrgA = "2c85846e-eda3-4380-952d-949907db0862"
const provisionOrgB = "3a73dd71-9cea-4f60-bd21-7d180727b595"

func provisioningFixture(t *testing.T) (string, []byte) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MILVAGO_HYBRID_PROVISION_DIR", dir)
	t.Setenv("MILVAGO_AGENT_CHANNEL_MODE", "strict")
	spec := readProvisioned(t, testChannelFile(t, provisionOrgA))
	spec.Tenants = []tenantMaterial{}
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "channel.json")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path, raw
}

func readProvisioned(t *testing.T, path string) channelSettings {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var spec channelSettings
	if err = json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	return spec
}

func TestHybridDeploymentDatabase(t *testing.T) {
	f := newInstallerBootstrapFixture(t)
	read := func() *DeploymentKey { return f.read(t, f.owner, f.csrf, "/api/deployment-key") }
	before := read()
	if before == nil {
		t.Fatal("missing initial deployment key")
	}
	path, _ := provisioningFixture(t)
	migration := &App{db: f.db, config: Config{Role: RoleMigrate, ContentKeys: f.config.ContentKeys}}
	if err := migration.ensureDeploymentKeys(t.Context()); err != nil {
		t.Fatal(err)
	}
	if after := read(); after == nil || after.ID != before.ID {
		t.Fatal("deployment key changed")
	}
	api := Config{Role: RoleAPI}
	if err := loadChannel(&api, path, bytes.Repeat([]byte{22}, 32)); err != nil || api.signedPolicies[f.org] == nil {
		t.Fatal("missing organization", err)
	}
	requireHTTP(t, f.call(t, "POST", "/api/deployment-key/revoke", map[string]any{}, f.owner, f.csrf, ""), 200)
	if err := migration.ensureDeploymentKeys(t.Context()); err != nil {
		t.Fatal(err)
	}
	if read() != nil {
		t.Fatal("hybrid deployment undid revocation")
	}
}

func TestHybridProvision(t *testing.T) {
	path, _ := provisioningFixture(t)
	migrate := Config{Role: RoleMigrate}
	if err := provisionHybridChannel(migrate, []string{provisionOrgA}); err != nil {
		t.Fatal(err)
	}
	first := readProvisioned(t, path)
	if len(first.Tenants) != 1 {
		t.Fatal("missing organization")
	}
	old := first.Tenants[0]
	if err := provisionHybridChannel(migrate, []string{provisionOrgB, provisionOrgA}); err != nil {
		t.Fatal(err)
	}
	updated := readProvisioned(t, path)
	if len(updated.Tenants) != 2 || !bytes.Equal(first.Key, updated.Key) || !bytes.Equal(first.Root, updated.Root) {
		t.Fatal("server changed")
	}
	a, b := updated.Tenants[0], updated.Tenants[1]
	if a.ID != provisionOrgA || b.ID != provisionOrgB || !bytes.Equal(a.Key, old.Key) || !bytes.Equal(a.Certificate, old.Certificate) || !bytes.Equal(a.Seed, old.Seed) || a.Keyset != old.Keyset {
		t.Fatal("replaced existing identity")
	}
	if bytes.Equal(a.Seed, b.Seed) || bytes.Equal(a.Key, b.Key) || bytes.Equal(a.Key, updated.Key) {
		t.Fatal("shared material")
	}
	for _, tenant := range updated.Tenants {
		cert, key, err := channelPair(tenant.Certificate, tenant.Key, true)
		if err != nil || key.PublicKey().Parameters() != mldsa.MLDSA87() || cert.KeyUsage&x509.KeyUsageCertSign == 0 || !cert.MaxPathLenZero {
			t.Fatal("invalid issuer")
		}
	}
	c := Config{Role: RoleAPI}
	if err := loadChannel(&c, path, bytes.Repeat([]byte{22}, 32)); err != nil || c.channel == nil || c.channel.allowLegacy || len(c.signedPolicies) != 2 {
		t.Fatal("strict API admission failed", err)
	}
	// A certificate issued by the new authority must remain scoped to its tenant.
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_, pin, err := c.channel.authorities[provisionOrgA].issue("9f78fd77-b190-4f90-b2d0-faf8a754f507", csr, now)
	if err != nil || !c.channel.verifier.AuthorizedFor(pin, provisionOrgA, now) || c.channel.verifier.AuthorizedFor(pin, provisionOrgB, now) {
		t.Fatal("invalid tenant binding", err)
	}
	if loadChannel(&Config{Role: RoleAPI}, path, a.Seed) == nil {
		t.Fatal("API accepted a reused session key")
	}
	before, err := os.Stat(path)
	if err != nil || before.Mode().Perm() != 0600 {
		t.Fatal("permissions")
	}
	if err = provisionHybridChannel(migrate, []string{provisionOrgA, provisionOrgB}); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("restart rewrote configuration")
	}
	if provisionHybridChannel(migrate, []string{provisionOrgB}) == nil {
		t.Fatal("silently removed organization")
	}
}

func TestHybridProvisionState(t *testing.T) {
	path, _ := provisioningFixture(t)
	dir := filepath.Dir(path)
	orgs := []string{provisionOrgA}
	checkRefusal := func() {
		t.Helper()
		if provisionHybridChannel(Config{Role: RoleMigrate}, orgs) == nil {
			t.Fatal("expected refusal")
		}
		if len(readProvisioned(t, path).Tenants) != 0 {
			t.Fatal("unexpected write")
		}
	}
	lock := filepath.Join(dir, ".provision.lock")
	if err := os.Mkdir(lock, 0700); err != nil {
		t.Fatal(err)
	}
	checkRefusal()
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	checkRefusal()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, path+".copy"); err != nil {
		t.Fatal(err)
	}
	checkRefusal()
}

func TestHybridProvisionRefusals(t *testing.T) {
	path, raw := provisioningFixture(t)
	orgs := []string{provisionOrgA}
	refuse := func(ids []string) {
		t.Helper()
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if provisionHybridChannel(Config{Role: RoleMigrate}, ids) == nil {
			t.Fatal("unexpected success")
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("changed input after refusal")
		}
	}
	for _, ids := range [][]string{nil, {"invalid"}, {provisionOrgA, provisionOrgA}} {
		refuse(ids)
	}
	if provisionHybridChannel(Config{Role: RoleAPI}, orgs) == nil {
		t.Fatal("API wrote secrets")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	refuse(orgs)
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	for _, value := range [][]byte{
		[]byte("{}"), append(bytes.Clone(raw), 'x'),
		bytes.Replace(raw, []byte(`"organizations":[]`), []byte(`"organizations":null`), 1),
		bytes.Replace(raw, []byte(`"organizations":[]`), []byte(`"organizations":[],"organizations":[]`), 1),
		bytes.Replace(raw, []byte(`"organizations":[]`), []byte(`"organizations":[],"Organizations":[]`), 1),
		bytes.ReplaceAll(raw, []byte("https://127.0.0.1"), []byte("https://wrong.invalid")),
	} {
		if err := os.WriteFile(path, value, 0600); err != nil {
			t.Fatal(err)
		}
		refuse(orgs)
	}
	if err := os.Rename(path, path+".saved"); err != nil {
		t.Fatal(err)
	}
	if provisionHybridChannel(Config{Role: RoleMigrate}, orgs) == nil {
		t.Fatal("missing source silently generated")
	}
	if err := os.Symlink(path+".saved", path); err != nil {
		t.Fatal(err)
	}
	refuse(orgs)
	t.Setenv("MILVAGO_HYBRID_PROVISION_DIR", "")
	if err := provisionHybridChannel(Config{Role: RoleMigrate}, nil); err != nil {
		t.Fatal(err)
	}
}
