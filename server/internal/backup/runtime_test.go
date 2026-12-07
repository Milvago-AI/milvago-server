//go:build linux

package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestArchiveSpoolRetryPreservesNativeState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spool")
	if err := PrepareArchiveSpool(path); err != nil {
		t.Fatal(err)
	}
	status := filepath.Join(path, "native-status-fixture")
	data := []byte("native status must not be cleared on a normal install retry")
	if err := os.WriteFile(status, data, 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(status)
	if err != nil {
		t.Fatal(err)
	}
	if err := PrepareArchiveSpool(path); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(status)
	value, readErr := os.ReadFile(status)
	if err != nil || readErr != nil || !os.SameFile(before, after) || !bytes.Equal(value, data) {
		t.Fatal("normal preparation discarded native archive status")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("spool permissions changed")
	}
}

func TestArchiveSpoolRejectsUnsafeRoots(t *testing.T) {
	for _, kind := range []string{"public", "writable", "sticky", "symlink", "file", "relative", "nul"} {
		t.Run(kind, func(t *testing.T) {
			parent := t.TempDir()
			path := filepath.Join(parent, "spool")
			switch kind {
			case "relative":
				path = "relative-spool-must-not-be-created"
			case "nul":
				path += "\x00"
			case "symlink":
				if err := os.Symlink(parent, path); err != nil {
					t.Fatal(err)
				}
			case "file":
				if err := os.WriteFile(path, []byte("PNG fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			default:
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				mode := os.FileMode(0755)
				if kind == "writable" {
					mode = 0777
				} else if kind == "sticky" {
					mode = 0700 | os.ModeSticky
				}
				if err := os.Chmod(path, mode); err != nil {
					t.Fatal(err)
				}
			}
			requireMaterialError(t, PrepareArchiveSpool(path))
		})
	}
}

func TestRuntimePublicBinaryInstallAndRetry(t *testing.T) {
	parent := t.TempDir()
	source := filepath.Join(parent, "source")
	target := filepath.Join(parent, "runtime")
	data := []byte("\x7fELFsynthetic-public-binary-not-executed")
	expected := sha256.Sum256(data)
	if err := os.WriteFile(source, data, 0644); err != nil {
		t.Fatal(err)
	}
	if err := InstallRuntime(source, target, expected); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(target, "pgbackrest")
	first, err := os.Lstat(path)
	if err != nil || first.Mode().Perm() != 0555 {
		t.Fatal("runtime was not executable and read-only", err)
	}
	if err := InstallRuntime(source, target, expected); err != nil {
		t.Fatal(err)
	}
	second, err := os.Lstat(path)
	if err != nil || !os.SameFile(first, second) {
		t.Fatal("matching binary was replaced", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := InstallRuntime(source, target, expected); err != nil {
		t.Fatal("mode-only interrupted copy did not resume", err)
	}
	final, err := os.Lstat(path)
	if err != nil || final.Mode().Perm() != 0555 || !os.SameFile(first, final) {
		t.Fatal("mode recovery replaced or weakened the binary", err)
	}
}

func TestRuntimeRejectsSourceAndDirectoryProblems(t *testing.T) {
	for _, kind := range []string{"zero_digest", "wrong_digest", "image", "source_symlink", "public_writable_source", "public_writable_directory", "relative_directory"} {
		t.Run(kind, func(t *testing.T) {
			parent := t.TempDir()
			source := filepath.Join(parent, "source")
			target := filepath.Join(parent, "runtime")
			data := []byte("\x7fELFsynthetic-public-binary-not-executed")
			if kind == "image" {
				data = []byte("PNG synthetic image")
			}
			expected := sha256.Sum256(data)
			if err := os.WriteFile(source, data, 0644); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "zero_digest":
				expected = [32]byte{}
			case "wrong_digest":
				expected[0] ^= 1
			case "source_symlink":
				link := source + "-link"
				if err := os.Symlink(source, link); err != nil {
					t.Fatal(err)
				}
				source = link
			case "public_writable_source":
				if err := os.Chmod(source, 0666); err != nil {
					t.Fatal(err)
				}
			case "public_writable_directory":
				if err := os.Mkdir(target, 0777); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(target, 0777); err != nil {
					t.Fatal(err)
				}
			case "relative_directory":
				target = "relative-runtime-must-not-be-created"
			}
			requireMaterialError(t, InstallRuntime(source, target, expected))
			if _, err := os.Lstat(filepath.Join(target, "pgbackrest")); !os.IsNotExist(err) {
				t.Fatal("invalid source published a runtime")
			}
		})
	}
}

func TestRuntimeExistingBinaryAndLinksAreNotOverwritten(t *testing.T) {
	for _, kind := range []string{"different_binary", "symlink", "hardlink", "root_symlink"} {
		t.Run(kind, func(t *testing.T) {
			parent := t.TempDir()
			source := filepath.Join(parent, "source")
			target := filepath.Join(parent, "runtime")
			outside := filepath.Join(parent, "outside")
			data := []byte("\x7fELFsynthetic-public-binary-not-executed")
			expected := sha256.Sum256(data)
			if err := os.WriteFile(source, data, 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(outside, data, 0600); err != nil {
				t.Fatal(err)
			}
			if kind == "root_symlink" {
				if err := os.Symlink(parent, target); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Mkdir(target, 0755); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(target, "pgbackrest")
				switch kind {
				case "different_binary":
					if err := os.WriteFile(path, []byte("\x7fELFold-public-binary"), 0555); err != nil {
						t.Fatal(err)
					}
				case "symlink":
					if err := os.Symlink(outside, path); err != nil {
						t.Fatal(err)
					}
				case "hardlink":
					if err := os.Link(outside, path); err != nil {
						t.Fatal(err)
					}
				}
			}
			requireMaterialError(t, InstallRuntime(source, target, expected))
			value, err := os.ReadFile(outside)
			if err != nil || !bytes.Equal(value, data) {
				t.Fatal("outside bytes changed", err)
			}
			info, err := os.Lstat(outside)
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatal("outside permissions changed", err)
			}
			if kind == "different_binary" {
				value, err := os.ReadFile(filepath.Join(target, "pgbackrest"))
				if err != nil || string(value) != "\x7fELFold-public-binary" {
					t.Fatal("old binary overwritten", err)
				}
			}
		})
	}
}

func TestRuntimeExpectedDigestRequiresImageBuildValue(t *testing.T) {
	previous := NativeDigest
	defer func() { NativeDigest = previous }()
	for _, value := range []string{"", "image/png", "00", string(bytes.Repeat([]byte("0"), 64))} {
		NativeDigest = value
		_, err := ExpectedNativeDigest()
		requireMaterialError(t, err)
	}
	value := sha256.Sum256([]byte("synthetic-build-output"))
	NativeDigest = hex.EncodeToString(value[:])
	got, err := ExpectedNativeDigest()
	if err != nil || got != value {
		t.Fatal("image-linked digest was not retained", err)
	}
}
