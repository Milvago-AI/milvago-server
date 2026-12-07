//go:build linux

package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func supportTestDigest(data map[string][]byte) [sha256.Size]byte {
	h := sha256.New()
	for _, name := range postgresSupportFiles {
		fmt.Fprintf(h, "%x  %s\n", sha256.Sum256(data[name]), name)
	}
	var digest [sha256.Size]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func supportTestFixture(t *testing.T) (string, string, map[string][]byte, [sha256.Size]byte) {
	t.Helper()
	base := t.TempDir()
	source, destination := filepath.Join(base, "source"), filepath.Join(base, "generation")
	if err := os.Mkdir(source, 0755); err != nil {
		t.Fatal(err)
	}
	data := map[string][]byte{
		postgresSupportFiles[0]: []byte("\x7fELFsynthetic-native-library"),
		postgresSupportFiles[1]: []byte("default_version = '1.0'\n"),
		postgresSupportFiles[2]: []byte("-- synthetic-private-extension\n"),
	}
	for name, value := range data {
		if err := os.WriteFile(filepath.Join(source, name), value, 0444); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := hex.DecodeString("08e2e4c0b2ace137ee996d61ecd9aacc1b93c64fa3609e5ca578e69e6463e857")
	if err != nil {
		t.Fatal(err)
	}
	var expected [sha256.Size]byte
	copy(expected[:], raw)
	if supportTestDigest(data) != expected {
		t.Fatal("fixture framing changed from its independent digest vector")
	}
	return source, destination, data, expected
}

func supportTestWrite(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if _, err := os.Lstat(path); err == nil {
		if err = os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresSupportInstallsExactReadOnlyGenerationAndRetriesWithoutReplacement(t *testing.T) {
	source, destination, data, expected := supportTestFixture(t)
	if VerifyPostgresSupportSource(source, expected) != nil || InstallPostgresSupport(source, destination, expected) != nil ||
		CheckPostgresSupport(destination, expected) != nil {
		t.Fatal("complete authenticated bundle was rejected")
	}
	identities := map[string]os.FileInfo{}
	for name, want := range data {
		path := filepath.Join(destination, name)
		got, err := os.ReadFile(path)
		info, statErr := os.Stat(path)
		if err != nil || statErr != nil || !bytes.Equal(got, want) || info.Mode().Perm() != 0444 {
			t.Fatal("installed bytes or mode differ", name, err, statErr)
		}
		identities[name] = info
	}
	if InstallPostgresSupport(source, destination, expected) != nil || CheckPostgresSupport(destination, expected) != nil {
		t.Fatal("matching retry failed")
	}
	for name, info := range identities {
		after, err := os.Stat(filepath.Join(destination, name))
		if err != nil || !os.SameFile(info, after) {
			t.Fatal("matching retry replaced an existing artifact", name)
		}
	}
}

func TestPostgresSupportResumesInterruptedCopiesAndModeOnlyRetries(t *testing.T) {
	for count := 0; count <= len(postgresSupportFiles); count++ {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			source, destination, data, expected := supportTestFixture(t)
			if err := os.Mkdir(destination, 0755); err != nil {
				t.Fatal(err)
			}
			for _, name := range postgresSupportFiles[:count] {
				supportTestWrite(t, filepath.Join(destination, name), data[name], 0600)
			}
			supportTestWrite(t, filepath.Join(destination, materialPending), []byte("partial-public-artifact"), 0600)
			if InstallPostgresSupport(source, destination, expected) != nil || CheckPostgresSupport(destination, expected) != nil {
				t.Fatal("interrupted matching generation could not resume")
			}
		})
	}
}

func TestPostgresSupportChangedGenerationRequiresNewVolume(t *testing.T) {
	source, destination, data, expected := supportTestFixture(t)
	if InstallPostgresSupport(source, destination, expected) != nil {
		t.Fatal("initial installation failed")
	}
	replacement := []byte("default_version = 'synthetic-next'\n")
	supportTestWrite(t, filepath.Join(source, postgresSupportFiles[1]), replacement, 0444)
	next := map[string][]byte{}
	for name, value := range data {
		next[name] = value
	}
	next[postgresSupportFiles[1]] = replacement
	if !errors.Is(InstallPostgresSupport(source, destination, supportTestDigest(next)), ErrMaterial) {
		t.Fatal("different generation replaced a published volume")
	}
	for name, want := range data {
		got, err := os.ReadFile(filepath.Join(destination, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("refused replacement changed an existing artifact", name)
		}
	}
	if CheckPostgresSupport(destination, expected) != nil {
		t.Fatal("refused replacement invalidated the original generation")
	}
}

func TestPostgresSupportRejectsUntrustedSourceBeforeCreatingDestination(t *testing.T) {
	for _, kind := range []string{"zero-digest", "wrong-digest", "png-library", "oversized-library", "oversized-control",
		"missing", "symlink", "directory", "fifo", "writable-file", "writable-directory", "root-symlink", "relative-root", "special-bits"} {
		t.Run(kind, func(t *testing.T) {
			source, destination, data, expected := supportTestFixture(t)
			control := filepath.Join(source, postgresSupportFiles[1])
			switch kind {
			case "zero-digest":
				expected = [sha256.Size]byte{}
			case "wrong-digest":
				expected = sha256.Sum256([]byte("unrelated-bundle"))
			case "png-library":
				data[postgresSupportFiles[0]] = []byte{137, 80, 78, 71}
				supportTestWrite(t, filepath.Join(source, postgresSupportFiles[0]), data[postgresSupportFiles[0]], 0444)
				expected = supportTestDigest(data)
			case "oversized-library":
				supportTestWrite(t, filepath.Join(source, postgresSupportFiles[0]), []byte("\x7fELF"+strings.Repeat("x", 1024*1024)), 0444)
			case "oversized-control":
				supportTestWrite(t, control, []byte(strings.Repeat("x", 16385)), 0444)
			case "missing", "symlink", "directory", "fifo":
				if err := os.Remove(control); err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "symlink":
					outside := filepath.Join(t.TempDir(), "outside")
					supportTestWrite(t, outside, data[postgresSupportFiles[1]], 0444)
					if err := os.Symlink(outside, control); err != nil {
						t.Fatal(err)
					}
				case "directory":
					if err := os.Mkdir(control, 0755); err != nil {
						t.Fatal(err)
					}
				case "fifo":
					if err := unix.Mkfifo(control, 0600); err != nil {
						t.Fatal(err)
					}
				}
			case "writable-file":
				if err := os.Chmod(control, 0666); err != nil {
					t.Fatal(err)
				}
			case "writable-directory":
				if err := os.Chmod(source, 0777); err != nil {
					t.Fatal(err)
				}
			case "root-symlink":
				link := filepath.Join(t.TempDir(), "linked-source")
				if err := os.Symlink(source, link); err != nil {
					t.Fatal(err)
				}
				source = link
			case "relative-root":
				source = "."
			case "special-bits":
				if err := os.Chmod(control, 0444|os.ModeSetuid); err != nil {
					t.Fatal(err)
				}
			}
			if !errors.Is(InstallPostgresSupport(source, destination, expected), ErrMaterial) {
				t.Fatal("untrusted source was accepted")
			}
			if _, err := os.Lstat(destination); !os.IsNotExist(err) {
				t.Fatal("source rejection created or changed the destination", err)
			}
		})
	}
}

func TestPostgresSupportRejectsUntrustedDestinationWithoutFollowingOrRepairingIt(t *testing.T) {
	for _, kind := range []string{"root-symlink", "writable-root", "sticky-root", "artifact-symlink", "artifact-hardlink", "artifact-fifo",
		"artifact-directory", "artifact-writable", "foreign-bytes", "unknown-file", "pending-symlink", "pending-hardlink",
		"pending-oversized", "pending-special-bits", "lock-special-bits", "lock-symlink"} {
		t.Run(kind, func(t *testing.T) {
			source, destination, data, expected := supportTestFixture(t)
			outside := filepath.Join(t.TempDir(), "outside")
			supportTestWrite(t, outside, data[postgresSupportFiles[0]], 0600)
			original, err := os.Stat(outside)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "root-symlink" {
				if err := os.Symlink(source, destination); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Mkdir(destination, 0755); err != nil {
					t.Fatal(err)
				}
				target := filepath.Join(destination, postgresSupportFiles[0])
				switch kind {
				case "writable-root":
					if err := os.Chmod(destination, 0777); err != nil {
						t.Fatal(err)
					}
				case "sticky-root":
					if err := os.Chmod(destination, 0755|os.ModeSticky); err != nil {
						t.Fatal(err)
					}
				case "artifact-symlink", "pending-symlink", "lock-symlink":
					if kind == "pending-symlink" {
						target = filepath.Join(destination, materialPending)
					}
					if kind == "lock-symlink" {
						target = filepath.Join(destination, materialLock)
					}
					if err := os.Symlink(outside, target); err != nil {
						t.Fatal(err)
					}
				case "artifact-hardlink", "pending-hardlink":
					if kind == "pending-hardlink" {
						target = filepath.Join(destination, materialPending)
					}
					if err := os.Link(outside, target); err != nil {
						t.Fatal(err)
					}
				case "artifact-fifo":
					if err := unix.Mkfifo(target, 0600); err != nil {
						t.Fatal(err)
					}
				case "artifact-directory":
					if err := os.Mkdir(target, 0755); err != nil {
						t.Fatal(err)
					}
				case "artifact-writable":
					supportTestWrite(t, target, data[postgresSupportFiles[0]], 0666)
				case "foreign-bytes":
					supportTestWrite(t, target, []byte("\x7fELFforeign-generation"), 0444)
				case "unknown-file":
					supportTestWrite(t, filepath.Join(destination, "unrelated"), []byte("keep"), 0600)
				case "pending-oversized":
					supportTestWrite(t, filepath.Join(destination, materialPending), []byte(strings.Repeat("x", 1024*1024+1)), 0600)
				case "pending-special-bits", "lock-special-bits":
					name := materialPending
					if kind == "lock-special-bits" {
						name = materialLock
					}
					supportTestWrite(t, filepath.Join(destination, name), []byte("private-staging"), 0600|os.ModeSetuid)
				}
			}
			if !errors.Is(InstallPostgresSupport(source, destination, expected), ErrMaterial) {
				t.Fatal("untrusted destination was accepted")
			}
			value, err := os.ReadFile(outside)
			after, statErr := os.Stat(outside)
			if err != nil || statErr != nil || !bytes.Equal(value, data[postgresSupportFiles[0]]) ||
				!os.SameFile(original, after) || after.Mode().Perm() != 0600 {
				t.Fatal("refusal followed or modified an outside file", err, statErr)
			}
		})
	}
}

func TestPostgresSupportCheckRequiresCompleteReadOnlyGenerationAndNeverCreatesIt(t *testing.T) {
	source, destination, _, expected := supportTestFixture(t)
	if !errors.Is(CheckPostgresSupport(destination, expected), ErrMaterial) {
		t.Fatal("missing generation was accepted")
	}
	if _, err := os.Stat(destination); !os.IsNotExist(err) {
		t.Fatal("read-only check created a directory")
	}
	if InstallPostgresSupport(source, destination, expected) != nil {
		t.Fatal("initial installation failed")
	}
	path := filepath.Join(destination, postgresSupportFiles[1])
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(CheckPostgresSupport(destination, expected), ErrMaterial) {
		t.Fatal("unpublished writable mode was accepted")
	}
	if InstallPostgresSupport(source, destination, expected) != nil || CheckPostgresSupport(destination, expected) != nil {
		t.Fatal("mode-only retry could not finish")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(CheckPostgresSupport(destination, expected), ErrMaterial) {
		t.Fatal("incomplete installed generation was accepted")
	}
}

func TestPostgresSupportPublicationHonorsExclusiveAndSharedVolumeLocks(t *testing.T) {
	source, destination, _, expected := supportTestFixture(t)
	root, err := runtimeRoot(destination)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	lock, err := materialFileLock(root, true)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(InstallPostgresSupport(source, destination, expected), ErrMaterial) {
		t.Fatal("parallel exclusive publication entered the generation")
	}
	lock.Close()
	if InstallPostgresSupport(source, destination, expected) != nil {
		t.Fatal("unlocked generation could not publish")
	}
	lock, err = materialFileLock(root, false)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if !errors.Is(InstallPostgresSupport(source, destination, expected), ErrMaterial) || CheckPostgresSupport(destination, expected) != nil {
		t.Fatal("shared validation failed to exclude a writer or another reader")
	}
}

func TestPostgresSupportExpectedDigestRejectsUnbuiltOrMalformedArtifacts(t *testing.T) {
	previous := PostgresSupportDigest
	defer func() { PostgresSupportDigest = previous }()
	for _, value := range []string{"", "image/png", strings.Repeat("0", 64), strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("x", 64)} {
		PostgresSupportDigest = value
		if _, err := ExpectedPostgresSupportDigest(); !errors.Is(err, ErrMaterial) {
			t.Fatal("unbuilt or malformed digest was accepted")
		}
	}
	PostgresSupportDigest = strings.Repeat("b", 64)
	if got, err := ExpectedPostgresSupportDigest(); err != nil || fmt.Sprintf("%x", got) != PostgresSupportDigest {
		t.Fatal("valid compiled digest was rejected")
	}
}
