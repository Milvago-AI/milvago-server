//go:build linux

package backup

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type materialPairFixture struct {
	ca, certificate, key []byte
	private              *ecdsa.PrivateKey
}

type shortClientProbeWriter struct{}

func (shortClientProbeWriter) Write([]byte) (int, error) { return 0, nil }

func TestClientProbeReadinessIsBoundedReadOnlyAndDoesNotRepairMaterial(t *testing.T) {
	now := time.Now().UTC()
	root := filepath.Join(t.TempDir(), "material")
	var output bytes.Buffer
	if err := ProbeClientMaterial(&output, root, now); err != nil || output.String() != "MILVAGO-BACKUP-CLIENT/1 unavailable\n" {
		t.Fatal("missing material was not reported by a completed probe")
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("probe created a missing private root")
	}
	files := materialFixture(t, ClientMaterial, now)
	if err := Materialize(bytes.NewReader(materialEnvelope(t, files)), ClientMaterial, root, now); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := ProbeClientMaterial(&output, root, now); err != nil || output.String() != "MILVAGO-BACKUP-CLIENT/1 ready\n" {
		t.Fatal("valid material was not reported ready")
	}
	for name, expected := range files {
		actual, err := os.ReadFile(filepath.Join(root, name))
		if err != nil || !bytes.Equal(actual, expected) {
			t.Fatal("read-only probe changed private material")
		}
	}
	changed := []byte("synthetic-divergent-material\n")
	if err := os.WriteFile(filepath.Join(root, "pgbackrest.conf"), changed, 0600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := ProbeClientMaterial(&output, root, now); err != nil || output.String() != "MILVAGO-BACKUP-CLIENT/1 unavailable\n" {
		t.Fatal("divergent material was reported ready")
	}
	actual, err := os.ReadFile(filepath.Join(root, "pgbackrest.conf"))
	if err != nil || !bytes.Equal(actual, changed) {
		t.Fatal("probe repaired committed material")
	}
}

func TestClientProbeOutputFailuresCannotBecomeACompletedReceipt(t *testing.T) {
	root := filepath.Join(t.TempDir(), "absent")
	for _, output := range []io.Writer{nil, shortClientProbeWriter{}} {
		if !errors.Is(ProbeClientMaterial(output, root, time.Now().UTC()), ErrMaterial) {
			t.Fatal("probe ignored a missing or truncated output")
		}
	}
}

func materialPair(t *testing.T, now time.Time, purpose x509.ExtKeyUsage, shared *ecdsa.PrivateKey, sans bool) materialPairFixture {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture-ca"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(2 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	if shared == nil {
		shared, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "fixture-client"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{purpose}}
	if sans {
		leaf.DNSNames = []string{"localhost"}
		leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &shared.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(shared)
	if err != nil {
		t.Fatal(err)
	}
	return materialPairFixture{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), shared}
}

func materialFixture(t *testing.T, role MaterialRole, now time.Time) map[string][]byte {
	t.Helper()
	files := map[string][]byte{"pgbackrest.conf": []byte("[global]\nlog-level-file=off\n")}
	if role == RepositoryMaterial {
		pair := materialPair(t, now, x509.ExtKeyUsageServerAuth, nil, true)
		files["ca.pem"], files["server.pem"], files["server.key"] = pair.ca, pair.certificate, pair.key
	} else {
		for _, prefix := range []string{"repo1-", "repo2-"} {
			pair := materialPair(t, now, x509.ExtKeyUsageClientAuth, nil, false)
			files[prefix+"ca.pem"], files[prefix+"client.pem"], files[prefix+"client.key"] = pair.ca, pair.certificate, pair.key
		}
	}
	return files
}

func materialEnvelope(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	values := make(map[string]string, len(files))
	for name, value := range files {
		values[name] = string(value)
	}
	data, err := json.Marshal(map[string]any{"files": values})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func requireMaterialError(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrMaterial) || err.Error() != "backup material is invalid or unavailable" {
		t.Fatal("material boundary did not refuse with a static error", err)
	}
}

func TestMaterialPrivateBootstrapAndIdempotence(t *testing.T) {
	for _, role := range []MaterialRole{ClientMaterial, RepositoryMaterial} {
		t.Run(string(role), func(t *testing.T) {
			now := time.Now().UTC()
			files := materialFixture(t, role, now)
			envelope := materialEnvelope(t, files)
			path := filepath.Join(t.TempDir(), "material")
			requireMaterialError(t, CheckMaterial(role, path, now))
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("readiness created a directory")
			}
			if err := Materialize(bytes.NewReader(envelope), role, path, now); err != nil {
				t.Fatal(err)
			}
			if err := CheckMaterial(role, path, now); err != nil {
				t.Fatal(err)
			}
			before := map[string]os.FileInfo{}
			for _, name := range append(materialNames(role), materialMarker) {
				info, err := os.Lstat(filepath.Join(path, name))
				if err != nil || info.Mode().Perm() != 0600 || !materialOwner(info, true) {
					t.Fatal("non-private output", err)
				}
				before[name] = info
			}
			if err := Materialize(bytes.NewReader(envelope), role, path, now); err != nil {
				t.Fatal(err)
			}
			for name, info := range before {
				after, err := os.Lstat(filepath.Join(path, name))
				if err != nil || !os.SameFile(info, after) {
					t.Fatal("matching retry replaced a committed file", err)
				}
			}
			marker, err := os.ReadFile(filepath.Join(path, materialMarker))
			if err != nil || bytes.Contains(marker, []byte("BEGIN PRIVATE KEY")) {
				t.Fatal("marker contains private key material", err)
			}
		})
	}
}

func TestMaterialEnvelopeRejectsMalformedAndHostileInputs(t *testing.T) {
	now := time.Now().UTC()
	files := materialFixture(t, ClientMaterial, now)
	valid := materialEnvelope(t, files)
	inputs := [][]byte{nil, []byte("\x89PNG\x00"), []byte("null"), []byte("[]"), []byte("{}"), []byte(`{"files":[]}`),
		[]byte(`{"files":{"../escape":"image/png"}}`), []byte(`{"files":{"pgbackrest.conf":{"type":"image/png"}}}`),
		[]byte(`{"files":{"pgbackrest.conf":"a","pgbackrest.conf":"b"}}`), append(append([]byte{}, valid...), []byte(" {}")...),
		append(append([]byte{}, valid[:len(valid)-1]...), []byte(`,"files":{}}`)...), bytes.Repeat([]byte("x"), maxEnvelope+1)}
	for i, input := range inputs {
		t.Run(big.NewInt(int64(i)).String(), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "material")
			requireMaterialError(t, Materialize(bytes.NewReader(input), ClientMaterial, path, now))
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("invalid envelope touched filesystem")
			}
		})
	}
	for _, value := range [][]byte{[]byte("a\x00b"), []byte("data:image/png;base64,synthetic"), bytes.Repeat([]byte("x"), maxMaterialFile+1)} {
		changed := materialFixture(t, ClientMaterial, now)
		changed["pgbackrest.conf"] = value
		requireMaterialError(t, Materialize(bytes.NewReader(materialEnvelope(t, changed)), ClientMaterial, filepath.Join(t.TempDir(), "material"), now))
	}
	requireMaterialError(t, Materialize(nil, ClientMaterial, filepath.Join(t.TempDir(), "material"), now))
	requireMaterialError(t, Materialize(bytes.NewReader(valid), MaterialRole("unknown"), filepath.Join(t.TempDir(), "material"), now))
}

func TestMaterialPKIRejectsMismatchesExpiryAndKeyReuse(t *testing.T) {
	now := time.Now().UTC()
	for _, kind := range []string{"wrong_key", "wrong_ca", "expired", "future", "zero_time", "wrong_purpose", "absent_purpose", "reused_key", "pem_prefix", "pem_suffix", "server_without_san"} {
		t.Run(kind, func(t *testing.T) {
			role := ClientMaterial
			files := materialFixture(t, role, now)
			at := now
			switch kind {
			case "wrong_key":
				files["repo1-client.key"] = files["repo2-client.key"]
			case "wrong_ca":
				files["repo1-ca.pem"] = files["repo2-ca.pem"]
			case "expired":
				at = now.Add(3 * time.Hour)
			case "future":
				at = now.Add(-time.Hour)
			case "zero_time":
				at = time.Time{}
			case "wrong_purpose", "absent_purpose":
				purpose := x509.ExtKeyUsageServerAuth
				if kind == "absent_purpose" {
					purpose = x509.ExtKeyUsageAny
				}
				pair := materialPair(t, now, purpose, nil, true)
				files["repo1-ca.pem"], files["repo1-client.pem"], files["repo1-client.key"] = pair.ca, pair.certificate, pair.key
			case "reused_key":
				first := materialPair(t, now, x509.ExtKeyUsageClientAuth, nil, false)
				second := materialPair(t, now, x509.ExtKeyUsageClientAuth, first.private, false)
				legacy, err := x509.MarshalECPrivateKey(second.private)
				if err != nil {
					t.Fatal(err)
				}
				files["repo1-ca.pem"], files["repo1-client.pem"], files["repo1-client.key"] = first.ca, first.certificate, first.key
				files["repo2-ca.pem"], files["repo2-client.pem"], files["repo2-client.key"] = second.ca, second.certificate, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: legacy})
				if bytes.Equal(files["repo1-client.key"], files["repo2-client.key"]) {
					t.Fatal("fixture did not change PEM encoding")
				}
			case "pem_prefix":
				files["repo1-client.key"] = append([]byte("image/png\n"), files["repo1-client.key"]...)
			case "pem_suffix":
				files["repo1-ca.pem"] = append(files["repo1-ca.pem"], []byte("image/png")...)
			case "server_without_san":
				role = RepositoryMaterial
				pair := materialPair(t, now, x509.ExtKeyUsageServerAuth, nil, false)
				files = map[string][]byte{"pgbackrest.conf": []byte("[global]\n"), "ca.pem": pair.ca, "server.pem": pair.certificate, "server.key": pair.key}
			}
			path := filepath.Join(t.TempDir(), "material")
			requireMaterialError(t, Materialize(bytes.NewReader(materialEnvelope(t, files)), role, path, at))
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("invalid PKI created material directory")
			}
		})
	}
}

func TestMaterialFilesystemRefusesLinksAndUnsafeModes(t *testing.T) {
	now := time.Now().UTC()
	files := materialFixture(t, ClientMaterial, now)
	data := materialEnvelope(t, files)
	for _, kind := range []string{"root_symlink", "world_directory", "file_symlink", "file_hardlink", "pending_symlink", "pending_hardlink", "lock_symlink", "lock_fifo"} {
		t.Run(kind, func(t *testing.T) {
			parent := t.TempDir()
			path := filepath.Join(parent, "material")
			outside := filepath.Join(parent, "outside")
			outsideBytes := files["pgbackrest.conf"]
			if err := os.WriteFile(outside, outsideBytes, 0600); err != nil {
				t.Fatal(err)
			}
			if kind == "root_symlink" {
				if err := os.Symlink(parent, path); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "world_directory":
					if err := os.Chmod(path, 0777); err != nil {
						t.Fatal(err)
					}
				case "file_symlink", "pending_symlink", "lock_symlink":
					name := "pgbackrest.conf"
					if kind == "pending_symlink" {
						name = materialPending
					}
					if kind == "lock_symlink" {
						name = materialLock
					}
					if err := os.Symlink(outside, filepath.Join(path, name)); err != nil {
						t.Fatal(err)
					}
				case "file_hardlink", "pending_hardlink":
					name := "pgbackrest.conf"
					if kind == "pending_hardlink" {
						name = materialPending
					}
					if err := os.Link(outside, filepath.Join(path, name)); err != nil {
						t.Fatal(err)
					}
				case "lock_fifo":
					if err := unix.Mkfifo(filepath.Join(path, materialLock), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			start := time.Now()
			requireMaterialError(t, Materialize(bytes.NewReader(data), ClientMaterial, path, now))
			if time.Since(start) > time.Second {
				t.Fatal("filesystem refusal blocked")
			}
			left, err := os.ReadFile(outside)
			if err != nil || !bytes.Equal(left, outsideBytes) {
				t.Fatal("outside file changed", err)
			}
		})
	}
}

func TestMaterialPartialBootstrapResumesButDivergentCommitDoesNot(t *testing.T) {
	now := time.Now().UTC()
	files := materialFixture(t, ClientMaterial, now)
	data := materialEnvelope(t, files)
	path := filepath.Join(t.TempDir(), "material")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range materialNames(ClientMaterial)[:2] {
		if err := os.WriteFile(filepath.Join(path, name), files[name], 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(path, materialPending), []byte("unfinished"), 0600); err != nil {
		t.Fatal(err)
	}
	requireMaterialError(t, CheckMaterial(ClientMaterial, path, now))
	if err := Materialize(bytes.NewReader(data), ClientMaterial, path, now); err != nil {
		t.Fatal(err)
	}
	if err := CheckMaterial(ClientMaterial, path, now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(path, materialPending)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("staging file left after publication")
	}
	for _, kind := range []string{"changed_file", "changed_marker", "missing_file", "public_key_mode", "other_role"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "material")
			if err := Materialize(bytes.NewReader(data), ClientMaterial, path, now); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "changed_file":
				if err := os.WriteFile(filepath.Join(path, "pgbackrest.conf"), []byte("changed"), 0600); err != nil {
					t.Fatal(err)
				}
			case "changed_marker":
				if err := os.WriteFile(filepath.Join(path, materialMarker), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "missing_file":
				if err := os.Remove(filepath.Join(path, "repo1-client.key")); err != nil {
					t.Fatal(err)
				}
			case "public_key_mode":
				if err := os.Chmod(filepath.Join(path, "repo1-client.key"), 0644); err != nil {
					t.Fatal(err)
				}
			case "other_role":
				requireMaterialError(t, CheckMaterial(RepositoryMaterial, path, now))
				requireMaterialError(t, Materialize(bytes.NewReader(materialEnvelope(t, materialFixture(t, RepositoryMaterial, now))), RepositoryMaterial, path, now))
				return
			}
			requireMaterialError(t, CheckMaterial(ClientMaterial, path, now))
			requireMaterialError(t, Materialize(bytes.NewReader(data), ClientMaterial, path, now))
		})
	}
}

func TestMaterialNonblockingLockAndConcurrentMatchingBootstrap(t *testing.T) {
	now := time.Now().UTC()
	data := materialEnvelope(t, materialFixture(t, ClientMaterial, now))
	path := filepath.Join(t.TempDir(), "material")
	var success atomic.Int32
	var wait sync.WaitGroup
	for range 16 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			err := Materialize(bytes.NewReader(data), ClientMaterial, path, now)
			if err == nil {
				success.Add(1)
			} else if !errors.Is(err, ErrMaterial) {
				t.Error("unexpected concurrent error")
			}
		}()
	}
	wait.Wait()
	if success.Load() == 0 {
		t.Fatal("no matching bootstrap completed")
	}
	if err := CheckMaterial(ClientMaterial, path, now); err != nil {
		t.Fatal(err)
	}
	root, err := privateRoot(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	lock, err := materialFileLock(root, true)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	requireMaterialError(t, CheckMaterial(ClientMaterial, path, now))
	requireMaterialError(t, Materialize(bytes.NewReader(data), ClientMaterial, path, now))
	if time.Since(start) > time.Second {
		t.Fatal("busy material lock blocked")
	}
	lock.Close()
	if err := CheckMaterial(ClientMaterial, path, now); err != nil {
		t.Fatal(err)
	}
}
